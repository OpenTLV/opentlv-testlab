# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

"""Verify the complete findings and known-defect workflow with synthetic evidence.

The findings-workflow job runs this script in a clean checkout, after it has
installed the pinned Probe package and checked out the pinned Probe and
Corpus revisions in build/deps. Each stage runs the installed opentlv-probe
on three checks of the pinned Fixed TLV dataset. Probe's own scripted stub
adapter answers in place of an adapter. It declares the fictional
implementation example-tlv and returns the conforming result of each case,
except where a stage scripts a synthetic mismatch. No real library runs, and
no observation describes a real defect.

Between the runs, the script applies TestLab's workflow to the evidence, as
a maintainer would: it records the finding in a findings registry under
build/findings-workflow, fills in the minimal reproduction template, writes
and checks known-defect declarations, records the fix, and renders the Bugs
and Findings report, with the commands and rules of scripts/findings.py and
scripts/known_defects.py. Probe decides every verdict, disposition,
declaration outcome, and exit code; the script only compares them with the
expected ones. See docs/findings-workflow.md.

Everything that the job uploads is written to build/findings-workflow. The
script checks at the end that the directory holds exactly the expected
files and no credential. The job uploads the directory only after the same
check, `python tests/findings_workflow.py check-artifact`, passes, so that
a failed run publishes only the evidence files written before the failure.
"""

import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys

from jsonschema import Draft202012Validator
from opentlv_probe import report_error


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "tests"))
import findings  # noqa: E402
import known_defects  # noqa: E402
import release_contract as contract  # noqa: E402
import test_reporting as reporting  # noqa: E402


BUILD = Path("build")
CORPUS = BUILD / "deps/opentlv-corpus"
PROBE = BUILD / "deps/opentlv-probe"
STUB = PROBE / "tests/stub_adapter.py"
OUTPUT = BUILD / "findings-workflow"
REGISTRY = OUTPUT / "findings"
HANDSHAKE = OUTPUT / "handshake.json"

# The fictional implementation of the synthetic fixtures. The stub declares
# it in its handshake, so no evidence names a real library.
EXAMPLE_TLV = {"name": "example-tlv", "version": "1.4.0", "revision": "1" * 40}

# The checks of the pinned dataset that the stages select.
NEW_CASE = "fixed.flat.000001"
DECLARED_CASE = "fixed.flat.000008"
CONTROL_CASE = "fixed.flat.000012"
CASES = (NEW_CASE, DECLARED_CASE, CONTROL_CASE)
NEW = f"{NEW_CASE}/decode"
DECLARED = f"{DECLARED_CASE}/decode"
CONTROL = f"{CONTROL_CASE}/decode"

# The synthetic mismatches. The declared check observes its little-endian
# tag in big-endian order, then also the value in reverse; the new check
# rejects empty input.
DEFECT = {"outcome": "accept", "elements": [{"tag": "3412", "value": "aabbcc"}]}
CHANGED = {"outcome": "accept", "elements": [{"tag": "3412", "value": "ccbbaa"}]}
NEW_DEFECT = {"outcome": "reject", "reason": "truncated.header.tag"}

# Synthetic issue and pull request numbers start at 900101, beyond those of
# the fixtures in tests/valid/finding-1/, and identify nothing real.
SYNTHETIC = "https://github.com/OpenTLV/opentlv-testlab"
DISCUSSION = f"{SYNTHETIC}/issues/900101"
REPORT_ISSUE = f"{SYNTHETIC}/issues/900102"
FIX_CHANGE = f"{SYNTHETIC}/pull/900103"
MAINTAINER = "marekcingel"

# The stages, in order. Each writes its files to OUTPUT/NN-<stage>.
STAGES = ("new", "reproduction", "tolerated", "new-beside-known", "changed", "redeclared", "fixed",
          "declaration-removed")
# The files of the evidence artifact, relative to OUTPUT: those of each
# stage, those of the whole run, and the registry record.
STAGE_FILES = ("known-defects.json", "responses.json", "report.json", "probe-stderr.txt")
TOP_FILES = ("handshake.json", "reproduction.md", "bugs-and-findings.md", "summary.md")
RECORD_FILE = re.compile(r"findings/TL-[0-9]{4}-001\.json")
# Credentials that must never reach a public artifact: GitHub tokens and
# private keys.
CREDENTIAL = re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})|-----BEGIN [A-Z ]*PRIVATE KEY")


def stage_directory(stage):
    return f"{STAGES.index(stage) + 1:02d}-{stage}"


def check_artifact(complete=False):
    """Check that OUTPUT holds only the files of the evidence artifact, and no credential.

    The job uploads OUTPUT only after this check passes, also after a
    failed stage, which leaves only the files of the stages before it.
    Return the files found, relative to OUTPUT, as POSIX paths.
    """
    allowed = set(TOP_FILES) | {f"{stage_directory(stage)}/{name}" for stage in STAGES for name in STAGE_FILES}
    require(OUTPUT.is_dir(), f"{OUTPUT} does not exist")
    found = set()
    for path in sorted(OUTPUT.rglob("*")):
        name = path.relative_to(OUTPUT).as_posix()
        if path.is_dir():
            continue
        require(path.is_file() and not path.is_symlink(), f"{name}: not a regular file")
        require(name in allowed or RECORD_FILE.fullmatch(name), f"{name}: not a file of the evidence artifact")
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            raise SystemExit(f"findings workflow: {name}: not UTF-8 text") from None
        require(not CREDENTIAL.search(text), f"{name}: contains a credential")
        found.add(name)
    if complete:
        missing = allowed - found
        require(not missing, f"missing evidence files: {sorted(missing)}")
        require(sum(bool(RECORD_FILE.fullmatch(name)) for name in found) == 1, "expected exactly one registry record")
    return found


def require(condition, message):
    if not condition:
        raise SystemExit(f"findings workflow: {message}")


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def canonical(value):
    return known_defects.canonical(value)


class Workflow:
    def __init__(self):
        self.pins = json.loads(Path("pins.json").read_bytes())
        self.testlab = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
        self.today = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
        self.finding = f"TL-{self.today[:4]}-001"
        server, repository, run = (os.environ.get(name) for name in
                                   ("GITHUB_SERVER_URL", "GITHUB_REPOSITORY", "GITHUB_RUN_ID"))
        attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "1")
        self.run_url = f"{server}/{repository}/actions/runs/{run}/attempts/{attempt}" if run else None
        self.adapter = {"name": "stub-adapter", "version": "0", "revision": self.pins["probe"]["commit"]}
        self.cases = {case: json.loads((CORPUS / "fixed/cases" / f"{case}.json").read_bytes()) for case in CASES}
        version = self.pins["probe"]["report_schema_version"]
        self.report_schema = Draft202012Validator(json.loads(
            (PROBE / f"src/opentlv_probe/report/schemas/report-{version}.schema.json").read_bytes()))
        self.declarations_schema = f"{known_defects.SCHEMA_PREFIX}{self.pins['probe']['known_defects_schema_version']}"
        self.runs = {}
        self.summary = []
        self.record = None

    # Probe runs

    def expected(self, case):
        return self.cases[case]["normative"]["assertions"][0]["expect"]["result"]

    def responses(self, changes):
        """Return the scripted responses: the expected result of each case, except the changed checks."""
        entries = []
        for case_id, case in self.cases.items():
            normative = case["normative"]
            assertion, = normative["assertions"]
            observation = changes.get(f"{case_id}/{assertion['key']}", assertion["expect"]["result"])
            entries.append({
                "subject": {"standard": normative["standard"], "configuration": normative["configuration"],
                            "input": normative["input"], "request": assertion["request"]},
                "response": {"status": "completed", "observation": observation},
            })
        return entries

    def document(self, *declarations):
        return {"schema": self.declarations_schema, "declarations": list(declarations)}

    def probe(self, stage, document, changes, cases=CASES):
        """Run Probe for one stage, check the report it writes, and return it."""
        require(STAGES[len(self.runs)] == stage, f"{stage}: stage out of order")
        directory = OUTPUT / stage_directory(stage)
        declarations, responses, report = (directory / name for name in STAGE_FILES[:3])
        write_json(declarations, document)
        write_json(responses, self.responses(changes))
        selection = [*contract.SELECTION, *(option for case in cases for option in ("--case", case))]
        adapter = ["python", "-I", STUB.as_posix(), "scripted", f"handshake={HANDSHAKE.as_posix()}",
                   f"responses={responses.as_posix()}"]
        command = ["opentlv-probe", "run", "--corpus", CORPUS.as_posix(), *selection,
                   "--known-defects", declarations.as_posix(), "--report", report.as_posix(), "--", *adapter]
        process = subprocess.run(command, capture_output=True, text=True, timeout=120)
        (directory / STAGE_FILES[3]).write_text(process.stderr, encoding="utf-8")
        require(report.is_file(), f"{stage}: Probe wrote no report (exit code {process.returncode}): {process.stderr}")

        result = json.loads(report.read_bytes())
        self.report_schema.validate(result)
        error = report_error(result)
        require(error is None, f"{stage}: invalid Probe report: {error}")
        require(result["ci"]["exit_code"] == process.returncode, f"{stage}: report and process exit codes differ")
        require(result["reproduction"]["command"] == command, f"{stage}: unexpected reproduction command")
        require(result["selection"]["cases"] == list(cases), f"{stage}: unexpected selection")
        recorded = result["known_defects"]
        require(recorded["sha256"] == sha256(declarations) and recorded["schema"] == self.declarations_schema
                and canonical(recorded["declarations"]) == canonical(document["declarations"]),
                f"{stage}: the report records other declarations than the stage passed")
        session, = result["implementations"]
        require(session["implementation"] == EXAMPLE_TLV and session["adapter"] == self.adapter,
                f"{stage}: the session names another implementation or adapter than the synthetic ones")
        run = {"stage": stage, "directory": directory, "report": result, "path": report,
               "session": session, "checks": {check["check_id"]: check for check in session["checks"]}}
        self.runs[stage] = run
        return run

    def expect(self, run, exit_code, reasons, checks, outcomes):
        """Compare Probe's decisions with the expected ones; Probe decides them, the script only compares."""
        stage, report, session = run["stage"], run["report"], run["session"]
        actual = (report["ci"]["exit_code"], set(report["ci"]["reasons"]))
        require(actual == (exit_code, set(reasons)), f"{stage}: CI result {actual}, expected {(exit_code, reasons)}")
        require(set(run["checks"]) == set(checks), f"{stage}: unexpected checks {sorted(run['checks'])}")
        for check_id, (verdict, disposition) in checks.items():
            check = run["checks"][check_id]
            require((check["verdict"], check["disposition"]) == (verdict, disposition),
                    f"{stage}: {check_id} is {check['verdict']}, {check['disposition']}; "
                    f"expected {verdict}, {disposition}")
        found = [(item["outcome"], item["cause"]) for item in session["declarations"]]
        require(found == outcomes, f"{stage}: declaration outcomes {found}, expected {outcomes}")
        counts = session["counts"]
        for disposition in ("known", "unresolved"):
            total = sum(check["disposition"] == disposition for check in session["checks"])
            require(counts[disposition] == total, f"{stage}: incorrect {disposition} count")
        require(counts["known"] + counts["unresolved"] == counts["fail"], f"{stage}: dispositions differ from fail")

    def same_evidence(self, stage, other, check_id):
        """Check that declarations changed only the disposition and declaration of a check."""
        ignored = {"disposition", "declaration"}
        first, second = (self.runs[name]["checks"][check_id] for name in (stage, other))
        require({k: v for k, v in first.items() if k not in ignored} == {k: v for k, v in second.items()
                                                                          if k not in ignored},
                f"{other}: the declarations changed the evidence of {check_id}")

    def note(self, run, decision):
        """Add the stage to the summary, with the results as Probe reported them."""
        def result(check):
            disposition = f"`{check['disposition']}`" if check["disposition"] else "no disposition"
            return f"`{check['verdict']}`, {disposition}"

        outcomes = ", ".join(f"`{item['outcome']}`" + (f" (`{item['cause']}`)" if item["cause"] else "")
                             for item in run["session"]["declarations"])
        reasons = ", ".join(f"`{reason}`" for reason in run["report"]["ci"]["reasons"]) or "None"
        others = "; ".join(f"`{c['check_id']}` {result(c)}" for c in run["session"]["checks"]
                           if c["check_id"] != DECLARED)
        self.summary.append([f"`{run['directory'].name}`", str(len(run["report"]["known_defects"]["declarations"])),
                             outcomes or "None", result(run["checks"][DECLARED]), others or "None",
                             str(run["report"]["ci"]["exit_code"]), reasons, decision])
        print(f"{run['stage']}: exit code {run['report']['ci']['exit_code']}, reasons {reasons}; {decision}")

    # TestLab workflow

    def observation(self, run, check_id):
        """Copy one check of a Probe report into a registry observation, unchanged."""
        check = run["checks"][check_id]
        evidence = {"report": f"sha256:{sha256(run['path'])}"}
        if self.run_url:
            evidence["run"] = self.run_url
        completed = check["execution"]["status"] == "completed"
        return {
            "kind": "probe-check",
            "date": self.today,
            "revisions": {"implementation": run["session"]["implementation"], "adapter": run["session"]["adapter"],
                          "testlab": self.testlab, "probe": self.pins["probe"]["commit"],
                          "corpus": self.pins["corpus"]["commit"]},
            "check_id": check["check_id"],
            "digest": check["digest"],
            "execution": check["execution"]["status"],
            "verdict": check["verdict"],
            "undeclared_limit": check["undeclared_limit"],
            "support_conflict": check["support_conflict"],
            "observation": check["response"]["observation"] if completed else None,
            "exit_code": run["report"]["ci"]["exit_code"],
            "evidence": evidence,
        }

    def event(self, kind, reason, **members):
        self.record["history"].append({"seq": len(self.record["history"]) + 1, "date": self.today, "event": kind,
                                       "actor": MAINTAINER, "reason": f"Synthetic: {reason}", **members})

    def save_record(self):
        """Write the record and require that the registry passes the registry check."""
        write_json(REGISTRY / f"{self.finding}.json", self.record)
        found = findings.registry_problems(REGISTRY)
        require(not found, f"registry check: {found}")

    def declaration(self, observation):
        """Return the reviewed, required declaration that copies a failed check observation of the record."""
        return {"finding": self.finding, "implementation": observation["revisions"]["implementation"],
                "check_id": observation["check_id"], "digest": observation["digest"],
                "observation": observation["observation"],
                "review": {"status": "reviewed", "reviewers": [MAINTAINER], "date": self.today}, "required": True,
                **known_defects.pinned_scope(self.pins)}

    def declaration_codes(self, document):
        """Apply TestLab's declaration rules, with the synthetic implementation as the pinned one."""
        require(not findings.registry_problems(REGISTRY), "the registry has problems")
        records = {path.stem: findings.load_record(path) for path in REGISTRY.glob("TL-*.json")}
        problems = known_defects.document_problems(document, "known-defects.json", records, [EXAMPLE_TLV],
                                                   self.pins["probe"]["known_defects_schema_version"],
                                                   known_defects.pinned_scope(self.pins))
        return {problem.code for problem in problems}

    def reproduction(self, run, observation):
        """Fill in the minimal reproduction template from the record and the case, and check it."""
        template = reporting.TEMPLATE_BLOCKS["reproduction"]
        normative = self.cases[DECLARED_CASE]["normative"]
        configuration = normative["configuration"]
        values = reporting.expected_values(dict(self.record, observations=[observation]))
        values.update({
            "Configuration": ", ".join(f"{configuration[field]['width']}-octet {configuration[field]['byte_order']} "
                                       f"{field} field" for field in ("tag", "length")),
            "Input": normative["input"]["octets"] or "empty",
            "Expected": f"`{json.dumps(self.expected(DECLARED_CASE))}`",
        })
        corpus = self.pins["corpus"]["commit"]
        lines = []
        for line in template:
            row = reporting.ROW.match(line)
            if row and row[1] not in {"Field", "---"}:
                line = f"| {row[1]} | {values[row[1]]} |"
            elif line.startswith("- <link to each contract clause"):
                line = "\n".join(f"- https://github.com/OpenTLV/opentlv-corpus/blob/{corpus}/fixed/README.md#{anchor}"
                                 for anchor in ("configuration", "element"))
            elif line.startswith("opentlv-probe run --corpus <"):
                line = shlex.join(run["report"]["reproduction"]["command"])
            elif line.startswith("<The smallest program"):
                line = ("None. The synthetic implementation has no API: Probe's stub adapter returns the scripted "
                        "observation. A real finding shows the direct call of the implementation here.")
            lines.append(line)
        text = "\n".join(lines) + "\n"
        require(not reporting.PLACEHOLDER.search(text), "the reproduction keeps a placeholder")
        remaining = iter(lines)
        require(all(line in remaining for line in reporting.fixed_lines(template)),
                "the reproduction lacks a fixed line of the template")
        require([f for f, _ in reporting.fields(lines)] == [f for f, _ in reporting.fields(template)],
                "the reproduction lacks a field of the template")
        (OUTPUT / "reproduction.md").write_text(
            "<!-- Synthetic minimal reproduction, filled in by tests/findings_workflow.py. -->\n\n" + text,
            encoding="utf-8")

    def new_record(self, found, reproduced):
        corpus = self.pins["corpus"]["commit"]
        self.record = {
            "schema": "urn:opentlv:testlab:schema:finding:1",
            "id": self.finding,
            "title": "Synthetic: the stub adapter reports a little-endian tag in big-endian order",
            "implementation": EXAMPLE_TLV,
            "class": "confirmed-defect",
            "owner": "adapter",
            "status": "open",
            "rationale": (
                "Synthetic example of the findings workflow verification. Fixed TLV reads the tag "
                "octets 3412 of a 2-octet little-endian tag field as the tag 1234, and the stub adapter reports "
                "3412. The stub stands in for an adapter whose library returns the right tag, so the adapter owns "
                "the defect."),
            "basis": [f"https://github.com/OpenTLV/opentlv-corpus/blob/{corpus}/fixed/cases/{DECLARED_CASE}.json",
                      f"https://github.com/OpenTLV/opentlv-corpus/blob/{corpus}/fixed/README.md"],
            "security_review": {
                "outcome": "no-security-impact", "reviewer": MAINTAINER, "date": self.today,
                "revisions": {"implementation": EXAMPLE_TLV, "testlab": self.testlab},
                "rationale": "Synthetic: the scripted observation reads no input and describes no implementation."},
            "disclosure": {"approver": MAINTAINER, "date": self.today},
            "observations": [found, reproduced],
            "issues": [{"role": "discussion", "url": DISCUSSION}],
            "fixes": [],
            "history": [],
        }
        self.event("recorded", "reproduced with the minimal reproduction; the tag byte order contradicts the "
                   "contract.", **{"class": "confirmed-defect", "owner": "adapter"})

    def write_summary(self):
        header = ("Stage", "Declarations", "Declaration outcomes", f"`{DECLARED}`", "Other checks", "Exit code",
                  "CI reasons", "TestLab decision")
        lines = [
            "# Findings workflow verification",
            "",
            "Synthetic evidence. Probe's scripted stub adapter answered for the fictional implementation "
            f"`example-tlv`, so no observation describes a real library. Probe `{self.pins['probe']['commit']}`, "
            f"Corpus `{self.pins['corpus']['commit']}`, TestLab `{self.testlab}`. "
            f"The record `{self.finding}` exists only in this evidence. See `docs/findings-workflow.md`.",
            "",
            "| " + " | ".join(header) + " |",
            "|" + " --- |" * len(header),
            *("| " + " | ".join(row) + " |" for row in self.summary),
        ]
        text = "\n".join(lines) + "\n"
        (OUTPUT / "summary.md").write_text(text, encoding="utf-8")
        if "GITHUB_STEP_SUMMARY" in os.environ:
            with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
                summary.write(text)

    def main(self):
        require(not OUTPUT.exists(), f"{OUTPUT} exists; remove it first")
        for case, observation in ((DECLARED_CASE, DEFECT), (DECLARED_CASE, CHANGED), (NEW_CASE, NEW_DEFECT)):
            require(canonical(self.expected(case)) != canonical(observation), f"{case}: the mismatch is the expectation")
        handshake = {
            "type": "handshake", "version": contract.PROTOCOL, "adapter": self.adapter, "implementation": EXAMPLE_TLV,
            "standards": [{**contract.STANDARD, "request": contract.DECODE,
                           "configurations": True, "capabilities": []}],
            "limits": {"complete": True, "known": []},
        }
        write_json(HANDSHAKE, handshake)
        passing = {NEW: ("pass", None), DECLARED: ("pass", None), CONTROL: ("pass", None)}

        # 1. A new finding: no declaration, so the mismatch is unresolved.
        new = self.probe("new", self.document(), {DECLARED: DEFECT})
        self.expect(new, 3, ["unresolved-mismatch"], {**passing, DECLARED: ("fail", "unresolved")}, [])
        self.note(new, "Screened as synthetic, no security impact; reproduce it")

        # 2. The minimal reproduction: only the declared check, same observation.
        reproduced = self.probe("reproduction", self.document(), {DECLARED: DEFECT}, cases=(DECLARED_CASE,))
        self.expect(reproduced, 3, ["unresolved-mismatch"], {DECLARED: ("fail", "unresolved")}, [])
        require(reproduced["checks"][DECLARED]["response"]["observation"] == DEFECT, "reproduction: another observation")
        self.new_record(self.observation(new, DECLARED), self.observation(reproduced, DECLARED))
        self.reproduction(reproduced, self.record["observations"][1])
        self.save_record()
        self.record["issues"].append({"role": "report", "url": REPORT_ISSUE})
        self.event("reported", "reported in TestLab, which owns the adapter, after approval.",
                   reference=REPORT_ISSUE, approver=MAINTAINER)
        self.record["status"] = "reported"
        self.save_record()
        declared = self.declaration(self.record["observations"][0])
        require(self.declaration_codes(self.document(declared)) == set(), "the declaration fails TestLab's rules")
        self.note(reproduced, f"Record `{self.finding}`, a confirmed adapter defect; report it; declare it")

        # 3. A tolerated finding: the declaration matches exactly.
        tolerated = self.probe("tolerated", self.document(declared), {DECLARED: DEFECT})
        self.expect(tolerated, 0, [], {**passing, DECLARED: ("fail", "known")}, [("matched", None)])
        self.same_evidence("new", "tolerated", DECLARED)
        self.note(tolerated, "None; the known finding keeps its `fail` verdict")

        # 4. A known finding does not hide a new one.
        beside = self.probe("new-beside-known", self.document(declared), {DECLARED: DEFECT, NEW: NEW_DEFECT})
        self.expect(beside, 3, ["unresolved-mismatch"],
                    {**passing, DECLARED: ("fail", "known"), NEW: ("fail", "unresolved")}, [("matched", None)])
        self.note(beside, f"Triage `{NEW}` as a new finding")

        # 5. A changed finding: another observation makes the declaration stale.
        changed = self.probe("changed", self.document(declared), {DECLARED: CHANGED})
        self.expect(changed, 1, ["stale-declaration", "unresolved-mismatch"],
                    {**passing, DECLARED: ("fail", "unresolved")}, [("stale", "observation-changed")])
        self.record["observations"].append(self.observation(changed, DECLARED))
        self.event("updated", "the adapter now also reverses the value; the new observation is added.")
        self.save_record()
        redeclared_item = self.declaration(self.record["observations"][2])
        require(self.declaration_codes(self.document(redeclared_item)) == set(),
                "the new declaration fails TestLab's rules")
        self.note(changed, "Add the observation with an `updated` event; review a new declaration")

        # 6. The reviewed new declaration matches again.
        redeclared = self.probe("redeclared", self.document(redeclared_item), {DECLARED: CHANGED})
        self.expect(redeclared, 0, [], {**passing, DECLARED: ("fail", "known")}, [("matched", None)])
        self.same_evidence("changed", "redeclared", DECLARED)
        self.note(redeclared, "None")

        # 7. A fixed finding: the declared check passes, so the declaration is stale.
        fixed = self.probe("fixed", self.document(redeclared_item), {})
        self.expect(fixed, 1, ["stale-declaration"], passing, [("stale", "passed")])
        self.note(fixed, "Remove the declaration")

        # 8. Without the declaration, the run succeeds; it is the regression evidence.
        removed = self.probe("declaration-removed", self.document(), {})
        self.expect(removed, 0, [], passing, [])
        self.record["fixes"].append({"date": self.today, "change": FIX_CHANGE,
                                     "regression": [self.observation(removed, DECLARED)]})
        self.event("fixed", "the adapter reports the tag in the byte order of the case; the check passes.")
        self.record["status"] = "fixed"
        self.save_record()
        require(self.declaration_codes(self.document(redeclared_item)) == {"finding-status"},
                "a declaration of the fixed finding passes TestLab's rules")
        require(self.declaration_codes(self.document()) == set(), "the empty document fails TestLab's rules")
        self.note(removed, f"Record the fix of `{self.finding}` with this run as regression evidence")

        status = findings.report(REGISTRY, OUTPUT / "bugs-and-findings.md")
        require(status == 0, "the Bugs and Findings report was not rendered")
        report = (OUTPUT / "bugs-and-findings.md").read_text(encoding="utf-8")
        require("| [Confirmed defects](#confirmed-defects) | 0 | 0 | 1 | 0 | 1 |" in report,
                "the report does not list the fixed confirmed defect")
        require(all(f"| `{kind}` |" in report for kind in ("recorded", "reported", "updated", "fixed")),
                "the report lacks a history event")
        self.write_summary()
        require(f"findings/{self.finding}.json" in check_artifact(complete=True), "the record is not in the evidence")
        print(f"Findings workflow: {len(self.runs)} Probe runs and the record {self.finding} verified")


def main(argv):
    if argv == ["check-artifact"]:
        found = check_artifact()
        print(f"Findings workflow evidence: {len(found)} file(s), only evidence files and no credential")
    elif not argv:
        Workflow().main()
    else:
        raise SystemExit("usage: python tests/findings_workflow.py [check-artifact]")


if __name__ == "__main__":
    main(sys.argv[1:])
