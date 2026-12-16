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
publishes, or reports a finding.

| Path | Contents |
| --- | --- |
| `findings/TL-YYYY-NNN.json` | One record per finding. The directory is created with the first record |
| [`schemas/finding-1.schema.json`](../schemas/finding-1.schema.json) | The JSON Schema of a record, version 1 |
| [`scripts/findings.py`](../scripts/findings.py) | The schema and consistency check of the whole registry |
| [`tests/test_findings.py`](../tests/test_findings.py), `tests/valid/finding-1/` | Tests of the check with synthetic records |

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

The schema accepts only the combinations that a Probe report version 1 can
contain, so a mistyped value cannot reach a later consumer, such as a
known-defect declaration:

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
4. Run the [local checks](development.md#run-the-local-checks). They run
   the registry check and its tests.
5. Open a pull request that links the discussion issue. A maintainer
   reviews the record and its evidence against the policy.

For a later decision, change the current members and append the matching
event in the same commit. [Reproduction and upstream reporting](reporting.md)
describes the report that a `reported` event links, and the
[correction](reporting.md#corrections) of a report that was wrong.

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

### Synthetic fixtures

The fixtures are fictional and report no real defect. `example-tlv` is
not a real library. Their check IDs use Corpus serials from `900001`,
which the Corpus never allocates, their revisions and digests repeat one
hexadecimal digit, and their issue, pull request, and run numbers start at
`900001`. Their IDs use serials from `901`, so that they stand out from
registry records. The registry rules for IDs apply only to `findings/`. The
[report examples](reporting.md#synthetic-examples) use the values of these
fixtures.

| Fixture | Shows |
| --- | --- |
| `confirmed-defect-fixed.json` | A library defect that is reported after approval and fixed, with regression evidence at the fixed release |
| `unsupported-capability-closed.json` | A correctly declared unsupported configuration, closed without a report |
| `undocumented-behavior-reported.json` | An undeclared limit, recorded as insufficient evidence and reclassified to the adapter |
| `insufficient-evidence-open.json` | A timeout that did not recur, without an owner, with an observation from outside Probe |
| `confirmed-defect-rerouted.json` | A defect first reported to the library, then corrected, reclassified to the adapter, reopened, reported in TestLab, and fixed. It keeps both reports and the old title in its history |

## Later work

- The Bugs and Findings report of [#38] renders reviewed records.
- The known-defect declarations of [#39] are taken from records: the
  implementation identity, check ID, definition digest, and canonical
  observation of a finding's Probe check observations, with the finding ID
  as the opaque reference that the Probe contract of [Probe #29] defines.

## Limits

- The check validates the current files only. It does not compare them
  with an earlier revision, so a rewritten or deleted history event, or a
  deleted last record of a year, is found only by review of the pull
  request diff.
- The check cannot verify that an assessment is right, that evidence
  matches its digest, or that a link exists. It never contacts a service.
- With one maintainer, the actor, security reviewer, and approver are the
  same person; see [roles](triage.md#roles).

[#38]: https://github.com/OpenTLV/opentlv-testlab/issues/38
[#39]: https://github.com/OpenTLV/opentlv-testlab/issues/39
[Probe #29]: https://github.com/OpenTLV/opentlv-probe/issues/29
