<!--
SPDX-FileCopyrightText: 2026 Marek Cingel
SPDX-License-Identifier: MIT
-->

# Findings registry

The findings registry is the versioned, public record of findings that
TestLab has triaged and disclosed. It applies the
[triage and disclosure policy](triage.md) and holds only findings whose
security-impact assessment found no security impact. Each record has a
stable ID, the exact implementation identity, the class and owner with
their rationale, the security review, the Probe checks and observations
with their evidence, issue links, and the history of decisions and fixes.

The registry is a directory of JSON files in this repository. Git versions
it, pull requests review every change, and GitHub issues own the
discussion. There is no database, service, or bot. No script creates,
publishes, or reports a finding. The
[Bugs and Findings report](#bugs-and-findings-report) renders the records
as one human-readable page.

| Path | Contents |
| --- | --- |
| `findings/TL-YYYY-NNN.json` | One record per finding. The directory is created with the first record |
| [`schemas/finding-1.schema.json`](../schemas/finding-1.schema.json) | The JSON Schema of a record, version 1 |
| [`scripts/findings.py`](../scripts/findings.py) | The schema and consistency check of the whole registry, and the renderer of the report |
| [`docs/bugs-and-findings.md`](bugs-and-findings.md) | The Bugs and Findings report, generated from the records |
| [`tests/test_findings.py`](../tests/test_findings.py), `tests/valid/finding-1/` | Tests of the check with synthetic records |
| [`tests/test_findings_report.py`](../tests/test_findings_report.py), [`tests/valid/bugs-and-findings.md`](../tests/valid/bugs-and-findings.md) | Tests of the report, and the report of the synthetic records |

The registry has no records yet. The complete Fixed TLV run has passed
every check, so there is no finding to record.

## What a record may contain

A record is public as soon as its pull request is opened, and a pushed
branch starts public CI. Add a record only when:

- the security reviewer has recorded an assessment of no security impact,
  so no potential or confirmed vulnerability is ever recorded here;
- the approver has approved publishing the finding;
- every piece of evidence is already public or is approved for
  publication, and none contains secrets, credentials, private data, or
  non-public inputs.

Keep a finding with any other assessment in the private channel that the
[triage policy](triage.md#private-handling) names. The schema accepts only
the outcome `no-security-impact`, so a record of any other outcome fails
the check, but the check cannot judge whether the assessment is right.

## Stable IDs

Each record has an ID of the form `TL-YYYY-NNN`, such as `TL-2026-001`.

- `YYYY` is the year of the record's `recorded` event, the date it was
  added to the registry.
- `NNN` is its serial in that year, from `001`, at least three digits. The
  next record takes the highest serial of the year plus one.
- The file name is the ID with `.json`.
- An ID is never reused, renumbered, or deleted. A record that turns out to
  be wrong is closed or reclassified with a reason, and stays.

Two pull requests that allocate the same ID add the same file and
conflict, so the second one must take the next serial before it merges.

## Record contract

`urn:opentlv:testlab:schema:finding:1` identifies the record version. A
change that existing records or consumers cannot read takes a new schema
version.

| Member | Contents |
| --- | --- |
| `schema` | `urn:opentlv:testlab:schema:finding:1` |
| `id` | The stable ID |
| `title` | One line of up to 128 characters |
| `implementation` | The exact implementation under test that the finding was confirmed against: `name`, `version`, and `revision`, as the Probe handshake reports them |
| `class` | `raw-observation`, `confirmed-defect`, `unsupported-capability`, `undocumented-behavior`, or `insufficient-evidence`; see [classification](triage.md#classification) |
| `owner` | `library`, `adapter`, `testlab-configuration`, `corpus`, or `probe`; see [ownership](triage.md#ownership). `null` only for a raw observation or insufficient evidence |
| `status` | `open`, `reported`, `fixed`, or `closed`; see [lifecycle](#lifecycle) |
| `rationale` | Why the evidence supports the class and the owner |
| `basis` | HTTPS links to the normative evidence: the Corpus case, the domain contract, and the standards they cite. At least one for a confirmed defect, unsupported capability, or undocumented behavior |
| `security_review` | `outcome` (`no-security-impact`), `reviewer`, `date`, the `revisions` assessed, and the `rationale` |
| `disclosure` | The `approver` and `date` of the approval to publish |
| `observations` | At least one [observation](#observations-and-evidence) |
| `issues` | Each with a `role` and an HTTPS `url`. At least one `discussion` issue, a GitHub issue that owns the discussion. A `report` issue is the entry in the owner's tracker |
| `fixes` | The verified [fixes](#fixes-and-regression-evidence), oldest first |
| `history` | The append-only [decision history](#decision-history) |

People are named by their GitHub login. Dates are `YYYY-MM-DD`. Commits are
full 40- or 64-character Git object IDs.

### Observations and evidence

An observation is one reproducible result, with the exact revisions that
produced it. Its `revisions` name the `implementation` identity and the
`testlab` commit.

| `kind` | Also required |
| --- | --- |
| `probe-check` | `revisions.adapter`, `revisions.probe`, and `revisions.corpus`; the `check_id` and definition `digest`; the Probe `execution` status, `verdict`, `undeclared_limit`, and `support_conflict`; the canonical `observation` of the adapter response, or `null`; the Probe `exit_code`; and the `evidence` |
| `other` | A `description` of behavior seen outside Probe, such as a build diagnostic, and an optional HTTPS `reference` |

The `evidence` of a Probe check is the SHA-256 of the report file as
`report`, the URL of the hosted run that retained it as `run`, or both.
Copy every value from the Probe report unchanged. The registry never
changes or recomputes a verdict, and a record never turns a `fail` into
another result.

The schema accepts only the combinations that a Probe report of one adapter
session, such as version 5, can contain, so a mistyped value cannot reach a
later consumer, such as a known-defect declaration:

| `execution` | `verdict` | `observation` |
| --- | --- | --- |
| `completed` | `pass` or `fail` | The canonical observation |
| `unsupported` | `unsupported` | `null` |
| `not-applicable` | `not-applicable` | `null` |
| `bad-request`, `protocol-error`, `crashed`, `timeout`, `harness-error`, `not-run` | `error` | `null` |

`undeclared_limit` and `support_conflict` are `true` only for an
`unsupported` check, and never both: Probe sets the first for an
undeclared limit and the second for any other cause.

At least one observation must have exactly the record's `implementation`
identity, and every observation must name the same implementation. Add
the observations of later runs, such as a recurrence at a newer revision,
with an `updated` event.

### Fixes and regression evidence

A fix records the `date` it was verified, the HTTPS link to the `change`
that contains it, such as a commit, pull request, or release, and at least
one `regression` observation at the fixed revisions. Each regression
observation of a Probe check has the verdict `pass`, and its check is one of
the record's observed checks. A fix for a finding seen outside Probe can
use an `other` observation.

## Lifecycle

| Status | Meaning |
| --- | --- |
| `open` | Recorded, and not reported to the owner, or reopened |
| `reported` | Reported to the owner after approval, and waiting for a fix |
| `fixed` | The owner's fix is verified by regression evidence |
| `closed` | No further action, for the reason in the history, such as an unsupported capability that is not a defect, or an owner that declined |

Only a confirmed defect or undocumented behavior is ever reported or fixed.
Nothing is reported upstream for an unsupported capability, insufficient
evidence, or an untriaged raw observation.

### Decision history

The history is the authoritative sequence of decisions. Each event has a
`seq` from 1 without gaps, a `date`, the `event`, the `actor`, and a
`reason`. Events are appended, never edited or removed; dates do not
decrease.

| Event | Allowed from | Sets | Also required |
| --- | --- | --- | --- |
| `recorded` | The first event only | Status `open`, `class`, `owner` | `class`, `owner` |
| `reclassified` | Any status | `class`, `owner`, or both, and at least one changes | |
| `reported` | `open` | Status `reported` | `reference`, a `report` issue URL; `approver` |
| `fixed` | `reported` | Status `fixed` | A new entry in `fixes` with the same date |
| `reopened` | `reported`, `fixed`, `closed` | Status `open` | |
| `closed` | `open`, `reported` | Status `closed` | |
| `updated` | Any status | Nothing | |

The record's `class`, `owner`, and `status` must equal the result of
replaying the history. After every event, a `reported` or `fixed` finding
has a reportable class, and every class other than a raw observation and
insufficient evidence has an owner. Every `report` issue has a `reported`
event and every `reported` event names a `report` issue. The security
review precedes the disclosure approval, which precedes the `recorded`
event.

### Corrections

A changed decision is a new event, never an edit of an earlier one. To
change the class or owner, append `reclassified` with the reason. To
correct another member, such as a wrong revision or link, change it and
append `updated` with a reason that states the old value. A finding that
regresses after a fix is reopened, not replaced, and keeps its earlier
fixes.

## Adding or updating a record

1. Complete the triage [decision workflow](triage.md#decision-workflow) up
   to the approval to publish. Open the public discussion issue in TestLab, and post the
   [minimal reproduction](reporting.md#minimal-reproduction) in it.
2. Copy the closest example from `tests/valid/finding-1/`, give it the next
   ID, and replace every value with the finding's own evidence. Remove the
   synthetic wording from the rationale.
3. Add the record's exact path to `REUSE.toml`, because JSON cannot carry a
   licensing header.
4. Render the [report](#bugs-and-findings-report) with
   `python scripts/findings.py report`.
5. Run the [local checks](development.md#run-the-local-checks). They run
   the registry check, the report check, and their tests.
6. Open a pull request that links the discussion issue. A maintainer
   reviews the record, its evidence, and the rendered report against the
   policy.

For a later decision, change the current members, append the matching
event, and render the report again in the same commit.
[Reproduction and upstream reporting](reporting.md) describes the report
that a `reported` event links, and the
[correction](reporting.md#corrections) of a report that was wrong.

## Bugs and Findings report

[`docs/bugs-and-findings.md`](bugs-and-findings.md) is the human-readable
report of the registry. It is generated from the records, never edited by
hand, and published with them on `main`. It has no other copy and no
release. To render it after a change to `findings/`, run:

```sh
python scripts/findings.py report
```

The command renders the report only when the whole registry passes the
[registry check](#checks). A record that fails the check, such as a record
without an assessment of no security impact or without a disclosure
approval, stops the command: it prints the problems in the format of the
check, and it writes no report.

### Sections

The report lists each finding once, in the section of its current class.
A reclassified finding moves to the section of its new class, and its
history shows the earlier class. A summary counts the findings of each
section by status.

| Section | Class | Reported to the owner |
| --- | --- | --- |
| Confirmed defects | Confirmed defect | After approval |
| Undocumented behavior | Undocumented behavior | After approval |
| Limitations | Unsupported capability | Never |
| Unresolved findings | Insufficient evidence | Never |
| Observations | Raw observation | Never |

Each finding then has its own part, with:

- the title, class, owner, status, exact implementation identity,
  rationale, normative basis, security review, disclosure approval,
  discussion and report issues, and a link to its record;
- each observation: for a Probe check, the check ID, definition digest,
  execution status, verdict, flags, canonical observation, exit code, and
  evidence; for another observation, its description and reference;
- each fix, with the date it was verified, the change, and its regression
  evidence;
- every history event in order, with the status, class, owner, report, or
  fix that it set, and its reason.

### What the report copies

- **No evaluation.** The report copies each execution status, verdict,
  flag, canonical observation, and exit code from the record, which copies
  them from the Probe report. It reads no Probe report, computes no
  verdict, and derives no status. The status and class are the record's
  own, which the registry check compares with the replayed history.
- **No other evidence.** The report shows only the members of records that
  passed the security review and were approved for publication. It reads
  nothing outside the registry and contacts no service.
- **Literal text.** Record text is shown on one line: each run of white
  space, including line breaks, becomes one space, and a control character
  becomes U+FFFD. Markdown characters are escaped, and a URL in text is not
  linked, so that a record cannot change the structure of the report or
  add a link, image, or HTML. URLs of the basis, issues, fixes, and
  evidence are links, with the characters that a URL cannot contain
  percent-encoded.

### Report checks

The `findings-report` pre-commit hook runs:

```sh
python scripts/findings.py report --check
```

It changes nothing. It fails with the same problems as the registry check,
and with `report-stale` when the committed report differs from the
rendering of the current records. A record change committed without the
rendered report fails, so the report keeps the status, fixes, and history
of every record.

The `findings-report-tests` hook runs
`python -m unittest discover -s tests -p test_findings_report.py`. The
tests check that both committed reports are current, that each fixture is
listed in the section of its class and counted by its status, that the
status, Probe results, fixes, and every history event equal the record,
that a changed verdict is shown as recorded and never derived from the
observation, that record text cannot add a table cell, link, or HTML, and
that a registry with a problem, such as an unreviewed record, is never
rendered. The `quality` CI job runs both hooks.

The [synthetic example](../tests/valid/bugs-and-findings.md) renders the
[synthetic fixtures](#synthetic-fixtures). Render it again after a fixture
changes:

```sh
python scripts/findings.py report --fixtures --registry tests/valid/finding-1 --output tests/valid/bugs-and-findings.md
```

`--fixtures` renders every `*.json` file of the directory that passes the
record rules, without the registry rules for IDs and file names, and marks
the report as synthetic.

## Checks

The `findings` pre-commit hook runs:

```sh
python scripts/findings.py check
```

It validates each file in `findings/` against the schema and then applies
the registry rules. Problems are printed on standard error as
`<file>: <code>: <message>`, and the command exits with status 1. A
missing `findings/` directory is an empty registry.

| Code | Rule |
| --- | --- |
| `file-name` | The directory holds only files named `TL-YYYY-NNN.json` |
| `json` | The file is UTF-8 JSON without duplicate members |
| `schema` | The record is valid against the schema, including formats such as dates and the Probe result combinations |
| `id-file`, `id-year`, `id-sequence` | The ID equals the file name, its year is the year of the `recorded` event, and the serials of each year run from `001` without gaps |
| `history-seq`, `history-first`, `history-date` | The history sequence, its first event, and the order of its dates |
| `history-transition`, `history-unchanged`, `history-class` | The allowed transitions, effective reclassifications, and the class and owner after each event |
| `state` | `class`, `owner`, and `status` equal the replayed history |
| `report-link` | `reported` events and `report` issues name each other |
| `fix-history` | One fix per `fixed` event, with the same date, in order |
| `fix-regression` | Regression evidence is for the same implementation, and each regression check passes and was observed |
| `implementation` | The observations name the record's implementation, and one has its exact identity |
| `issue-duplicate` | No issue URL is listed twice |
| `review-date` | The security review, the disclosure approval, and the `recorded` event are in order |

The `findings-tests` hook runs
`python -m unittest discover -s tests -p test_findings.py`, the registry
tests only. The tests check that every fixture in `tests/valid/finding-1/`
passes, that schema-valid changes to a fixture fail with the expected code,
and that the schema rejects other outcomes than `no-security-impact`, every
unreportable class that is reported or fixed, and every Probe result
combination outside the table above. The `quality` CI job runs
both hooks.

The `findings-workflow` CI job applies the registry check and the report
to a synthetic record that it builds from the Probe reports of each stage
of a finding; see [findings workflow verification](findings-workflow.md).

### Synthetic fixtures

The fixtures are fictional and report no real defect. `example-tlv` is
not a real library. Their check IDs use Corpus serials from `900001`,
which the Corpus never allocates, their revisions and digests repeat one
hexadecimal digit, and their issue, pull request, and run numbers start at
`900001`. Their IDs use serials from `901`, so that they stand out from
registry records. The registry rules for IDs apply only to `findings/`. The
[report examples](reporting.md#synthetic-examples) use the values of these
fixtures, and the
[synthetic Bugs and Findings report](../tests/valid/bugs-and-findings.md)
renders them.

| Fixture | Shows |
| --- | --- |
| `confirmed-defect-fixed.json` | A library defect that is reported after approval and fixed, with regression evidence at the fixed release |
| `unsupported-capability-closed.json` | A correctly declared unsupported configuration, closed without a report |
| `undocumented-behavior-reported.json` | An undeclared limit, recorded as insufficient evidence and reclassified to the adapter |
| `insufficient-evidence-open.json` | A timeout that did not recur, without an owner, with an observation from outside Probe |
| `confirmed-defect-rerouted.json` | A defect first reported to the library, then corrected, reclassified to the adapter, reopened, reported in TestLab, and fixed. It keeps both reports and the old title in its history |

## Known-defect declarations

The [known-defect declarations](known-defects.md) that the Fixed TLV run
passes to Probe are taken from records: each copies the implementation
identity, check ID, definition digest, and canonical observation of a
failed Probe check observation of an open or reported confirmed defect,
with the record ID as the opaque finding reference that the Probe contract
of [Probe #29] defines. Their check fails when a declared record is fixed,
closed, or reclassified, or when its evidence differs from the declaration,
so remove or update the declaration in the pull request that changes the
record.

## Limits

- The check validates the current files only. It does not compare them
  with an earlier revision, so a rewritten or deleted history event, or a
  deleted last record of a year, is found only by review of the pull
  request diff.
- The check cannot verify that an assessment is right, that evidence
  matches its digest, or that a link exists. It never contacts a service.
- The report shows the current records only. Earlier versions of a record
  and of the report are in the Git history.
- The report check cannot judge whether record text is neutral or right.
  The maintainer reviews the rendered report in the pull request.
- With one maintainer, the actor, security reviewer, and approver are the
  same person; see [roles](triage.md#roles).

[Probe #29]: https://github.com/OpenTLV/opentlv-probe/issues/29
