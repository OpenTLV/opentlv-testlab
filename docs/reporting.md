<!--
SPDX-FileCopyrightText: 2026 Marek Cingel
SPDX-License-Identifier: MIT
-->

# Reproduction and upstream reporting

This guide defines how maintainers reproduce a triaged finding, report it to
the component that owns it, and correct a report that turns out to be
wrong. It applies the [triage and disclosure policy](triage.md) and links
each report to its record in the [findings registry](findings-registry.md).
The same templates, evidence standard, and approval steps apply to OpenTLV
and to every external implementation.

A person fills in each template and sends it. No workflow, script, or bot
in TestLab creates an issue, posts a comment, or contacts the maintainers of
an implementation, and no deadline sends or publishes a report.

| Template | Purpose | Where it goes |
| --- | --- | --- |
| [Minimal reproduction](#minimal-reproduction) | The smallest input, configuration, and exact revisions that show the finding, with its evidence | The private channel until the security review allows publication, then the TestLab discussion issue |
| [Upstream report](#upstream-report) | The report to the owner of a confirmed defect or undocumented behavior | The owner's tracker, after approval |
| [Correction](#correction) | A correction of an earlier report | The same place as the report it corrects, after approval |

## Before reporting

Report a finding upstream only when all of the following are true. The
approver checks them before approving the report.

- [ ] The class is a confirmed defect or undocumented behavior. Nothing is
  reported for an unsupported capability, insufficient evidence, or an
  untriaged raw observation.
- [ ] The finding has an owner. For the library, it is reproduced through
  the library's public API without the adapter. For the adapter, the same
  call shows that the library returns the right result.
- [ ] The [minimal reproduction](#minimal-reproduction) is complete and was
  run from a clean checkout at the recorded revisions.
- [ ] The normative basis cites the Corpus case and the clauses of its
  domain contract that determine the expected result.
- [ ] For a public report, the security reviewer has recorded an assessment
  of no security impact, and every piece of evidence is public or approved
  for publication. Otherwise, follow
  [confidential handling](#confidential-handling).
- [ ] The owner's tracker has no report of the same behavior. If one
  exists, add the evidence there instead of opening another.
- [ ] The newest release or default branch of the owner was checked, and
  the report states the newest version that still shows the behavior.
- [ ] The approver has approved the text and the route.

Record the approval in the discussion issue, or in the private channel
before publication. After sending, add the `reported` event with the report
URL and the approver to the
[registry record](findings-registry.md#decision-history).

## Where to report

| Owner | Report in |
| --- | --- |
| Library | The tracker that the library names in its contribution guide. For OpenTLV, an issue in [OpenTLV/opentlv] |
| Adapter, TestLab configuration | An issue in TestLab |
| Corpus | An issue in [OpenTLV Corpus]; the verdict stands until the Corpus changes |
| Probe | An issue in [OpenTLV Probe] |

If the tracker has its own issue form, fill in the form and put the template
sections that it does not ask for in its free-text field. Keep every field
of the template.

## Fair reporting

- **Equal treatment.** Reports about OpenTLV, its adapters, and TestLab
  itself use the same templates and route as reports about external
  implementations. The [synthetic examples](#synthetic-examples) show both.
- **Normative evidence only.** State what the cited contract requires and
  what the implementation returns. Do not compare the implementation with
  others, count how many implementations behave alike, or rank
  implementations.
- **Neutral wording.** Describe the behavior, not the project. Claim no
  severity or impact beyond the recorded assessment.
- **One finding per report.** Send one report for each registry record.
  Group related checks only when they share the same cause and record.
- **Owner first.** Report a finding as soon as it is approved, and do not
  discuss it outside its TestLab issue before the owner has the report.
- **No pressure.** Set no deadline and send no automatic reminders. Do not
  mention individual maintainers; use the tracker's normal process. When
  the owner does not respond, the approver decides the next step, as the
  [escalation paths](triage.md#escalation-paths) state.
- **Open to correction.** Ask the owner to point out errors, and correct
  them in the same place, as described in [corrections](#corrections).

## Confidential handling

A finding with a potential or confirmed security impact never uses a public
route. Apply the [private handling](triage.md#private-handling) of the
triage policy:

- Fill in the minimal reproduction only in the private vulnerability report
  of the affected repository, or in the private channel that an external
  implementation names.
- Send the upstream report only through the owner's private security route,
  after approval. Use the private report reference as the finding; the
  registry does not record such a finding.
- Keep inputs, reports, and programs in the ignored `build/` directory or
  in the private channel, and retain them as described in
  [private evidence](triage.md#private-evidence). Do not push a branch, open a pull request, or
  start a public run to reproduce it.
- Quote no non-public input, credential, token, or private data in any
  template, also in a private report, unless the owner needs it to
  reproduce the finding.

A public report whose analysis later shows a potential security impact
moves to the private route. Ask the owner privately how to handle the
public issue; do not add the new analysis to it.

### Private lifecycle

A private finding has three documents. Each has its own state, and a change
in one never implies a change in another:

| Document | Purpose | States to record | Moves on when |
| --- | --- | --- | --- |
| [Internal record](triage.md#internal-record) | Full evidence and decisions, for the maintainers handling the finding | Open, closed | Maintainers decide. It stays private and is retained after closure |
| Upstream report | What the owner needs to reproduce and fix the finding | Not approved, approved, sent, answered, fixed or declined | The approver approves the text and the route, and a person sends it. The owner decides the rest |
| Public advisory | Sanitized text for users | Not approved, approved, published | The approver approves disclosure separately |

- Approval to contact the owner is not approval to disclose, and a sent
  report, an upstream fix, or a closed upstream advisory is not either.
- Write the upstream report from the template for its reader. Do not forward
  the internal record, its evidence archive, or a link to it. Send further
  evidence only when the owner needs it, after the approver agrees.
- An upstream advisory belongs to the owner. Record its reference and state
  in the internal record, but do not treat it as the record.
- For a finding that an OpenTLV repository owns, no upstream report is
  needed. The internal record and the public advisory stay separate.

### Private follow-up

After sending a private report:

1. Record the route, the date, the approver, and the exact text sent in the
   internal record. Set the date of the disclosure review, by default 90
   days after the notification, as the shared [security policy] defines.
2. Continue only in the private channel that the owner uses. Preserve each
   reply that affects a decision as evidence, and record its date.
3. When the owner provides a fix, verify it privately with the original
   reproduction at exact revisions, and record the result as new evidence.
   Keep the earlier evidence and the original Probe verdict.
4. When the owner does not respond or disagrees, the approver decides the
   next step. Do not send automatic reminders or move to a public route.
5. At the disclosure review, the approver decides whether to publish, extend
   the window, or keep waiting, and records the reason. The review date is
   not a deadline for the owner, and nothing is published when it passes.
6. Before publication, get separate approval for the public text, coordinate
   its timing and credit, and check that evidence is stored
   [outside the temporary private fork](triage.md#storing-evidence).
7. Close the internal record when no step is open. Then follow
   [retention and cleanup](triage.md#retention-and-cleanup).

None of these steps changes a Probe verdict or a Corpus expectation. A
normative question goes to the Corpus without details of the finding.

## Using the templates

Copy the template into the issue or comment. Replace every `<...>`
placeholder with the finding's own values, and keep every other line as it
is. Write `None` and the reason for a field that does not apply. Copy
revisions, check IDs, digests, verdicts, and observations unchanged from
the Probe report and the registry record.

### Minimal reproduction

Reduce the finding to the smallest input and configuration that still show
it, and run only its check with `--case`. Use a fresh report path for each
run whose evidence you keep. Link the case file at the exact Corpus commit,
so that the case stays the same when the Corpus changes.

````markdown template reproduction
## Minimal reproduction

| Field | Value |
| --- | --- |
| Finding | <finding ID, or the private report reference> |
| Implementation | `<name>` <version> at `<revision>` |
| Adapter | `<name>` <version> at `<revision>` |
| TestLab | `<commit>` |
| Probe | `<commit>` |
| Corpus | `<commit>` |
| Check | `<check ID>` |
| Definition digest | `<sha256:digest>` |
| Case | <link to the case file at the Corpus commit> |
| Configuration | <tag and length widths and byte orders> |
| Input | <octets as lowercase hexadecimal, or empty> |
| Expected | `<expected result of the case>` |
| Observed | `<canonical observation from the Probe report, or null>` |
| Probe result | execution `<status>`, verdict `<verdict>`, `undeclared_limit` <true or false>, `support_conflict` <true or false>, exit code <code> |
| Report | `<sha256:digest of the report file>` |
| Run | <hosted run URL, or None for a local run> |
| Classification | <class, owned by the owner, or Not classified yet> |

## Normative basis

- <link to each contract clause that determines the expected result>

## Through Probe

```sh
opentlv-probe run --corpus <Corpus checkout> --case <case ID> --report <new report file> -- <adapter command>
```

## Without the adapter

<The smallest program that calls the public API of the implementation with the same configuration and input, and what it returns.>
````

### Upstream report

Give the issue a neutral title that names the behavior, such as
`Decode rejects empty input with 1-octet tag and length fields`. The
_About this report_ section is the same in every report.

````markdown template report
## Summary

<One or two neutral sentences: the input, the result, and what the contract requires.>

## Affected version

| Field | Value |
| --- | --- |
| Implementation | `<name>` <version> at `<revision>` |
| Newest version checked | <the newest release or commit that still shows the behavior> |

## Expected behavior

<What the contract requires for this input and configuration.>

- <link to each contract clause that determines the expected result>

## Observed behavior

<What the implementation returns, quoted from the evidence.>

## Steps to reproduce

<The smallest program that calls the public API with the configuration and input, and what it returns.>

## Evidence

| Field | Value |
| --- | --- |
| Finding | <finding ID> |
| Discussion | <TestLab discussion issue URL> |
| Classification | <class, owned by the owner> |
| Check | `<check ID>` |
| Definition digest | `<sha256:digest>` |
| Case | <link to the case file at the Corpus commit> |
| Adapter | `<name>` <version> at `<revision>` |
| TestLab | `<commit>` |
| Probe | `<commit>` |
| Corpus | `<commit>` |
| Probe result | execution `<status>`, verdict `<verdict>`, `undeclared_limit` <true or false>, `support_conflict` <true or false>, exit code <code> |
| Observed | `<canonical observation from the Probe report, or null>` |
| Report | `<sha256:digest of the report file>` |
| Run | <hosted run URL, or None for a local run> |
| Security review | no security impact, <YYYY-MM-DD> |

## About this report

This report comes from conformance testing with OpenTLV TestLab, which runs OpenTLV Corpus cases through OpenTLV Probe and an adapter for the implementation.
The expected behavior comes from the normative contract cited above, not from the behavior of other implementations.
The same templates and evidence standard apply to OpenTLV's own code.
A maintainer reviewed and approved this report, and a person sent it. Nothing in TestLab contacts maintainers automatically.
If you see a security impact that the review missed, please continue through your private security reporting channel.
If the analysis is wrong, please say so here. We will post a correction in this issue and keep the earlier text.
There is no deadline, and there will be no automatic reminders.
````

### Correction

````markdown template correction
## Correction

This corrects the analysis in this report. The earlier text is kept as it was written.

| Field | Value |
| --- | --- |
| Finding | <finding ID> |
| Report corrected | <URL of this report> |
| Registry event | `<event>`, seq <number>, <YYYY-MM-DD> |
| Now reported at | <URL of the new report, or None> |

## What was wrong

<The earlier statement, quoted, and why it is wrong.>

## Evidence

<The evidence that shows it, with exact revisions.>

## Effect on this report

<What the owner of this tracker can do with the report now, such as close it.>
````

## Corrections

A report can turn out to be wrong: the owner shows that the reproduction
was wrong, the cause is in another component, or the Corpus changes the
expectation. Correct it openly:

1. Record the new evidence and the decision in the TestLab discussion
   issue, or in the private channel for a private report.
2. Update the registry record with a new event and its reason:
   `reclassified` for a changed class or owner, `updated` for another
   member, with the old value in the reason, or `closed` when no further
   action is needed. Never edit or remove an earlier event or observation.
3. After approval, post a correction in the same place as the report. Do
   not delete or rewrite the report. If you can edit it, add only a first
   line that links the correction.
4. When the owner changes, append `reopened` and report the finding to the
   new owner as a new report. The earlier report stays in the record's
   `issues`, and both reports keep their `reported` events.
5. Ask the owner of the earlier tracker to close its issue. Only they
   decide.

The registry check accepts this sequence, and it rejects a second report
without `reopened` and a record that drops the earlier report. The fixture
`confirmed-defect-rerouted.json` in `tests/valid/finding-1/` records the
[correction example](#correction-of-tl-2026-905-on-the-library-report).

## Traceability

Each document links the others, so any of them leads to the evidence and
the decisions:

| Document | Links to | Through |
| --- | --- | --- |
| Registry record | The discussion issue, each report, the evidence, and each decision | `issues`, `observations`, `fixes`, and `history` |
| Discussion issue | The registry record, the reproduction, and each report | The person who updates it |
| Minimal reproduction | The finding, the exact revisions, the case at its Corpus commit, and the Probe report | Its field table |
| Upstream report | The finding, the discussion issue, the classification, the evidence, and the security review | Its _Evidence_ table |
| Correction | The finding, the report it corrects, the registry event, and the new report | Its field table |

## Synthetic examples

These examples are fictional and report no real defect. `example-tlv` and
its API are not real, the Corpus cases from `fixed.flat.900001` do not
exist, and the revisions, digests, and URLs identify nothing real. Each
example uses the values of the synthetic registry record that it names in
`tests/valid/finding-1/`.

The reports to `example-tlv` and to TestLab's own adapter use the same
template and contain the same fields.

### Reproduction of TL-2026-901

The library rejects empty input. This reproduction is posted in the
TestLab discussion issue after the security review.

````markdown example reproduction TL-2026-901
## Minimal reproduction

| Field | Value |
| --- | --- |
| Finding | TL-2026-901 |
| Implementation | `example-tlv` 1.4.0 at `1111111111111111111111111111111111111111` |
| Adapter | `example-tlv-adapter` 0.1.0 at `3333333333333333333333333333333333333333` |
| TestLab | `3333333333333333333333333333333333333333` |
| Probe | `4444444444444444444444444444444444444444` |
| Corpus | `5555555555555555555555555555555555555555` |
| Check | `fixed.flat.900001/decode` |
| Definition digest | `sha256:6666666666666666666666666666666666666666666666666666666666666666` |
| Case | https://github.com/OpenTLV/opentlv-corpus/blob/5555555555555555555555555555555555555555/fixed/cases/fixed.flat.900001.json |
| Configuration | 1-octet tag and length fields, big-endian |
| Input | empty |
| Expected | `{"outcome": "accept", "elements": []}` |
| Observed | `{"outcome": "reject", "reason": "truncated.header.tag"}` |
| Probe result | execution `completed`, verdict `fail`, `undeclared_limit` false, `support_conflict` false, exit code 3 |
| Report | `sha256:7777777777777777777777777777777777777777777777777777777777777777` |
| Run | https://github.com/OpenTLV/opentlv-testlab/actions/runs/900001/attempts/1 |
| Classification | Confirmed defect, owned by the library |

## Normative basis

- https://github.com/OpenTLV/opentlv-corpus/blob/5555555555555555555555555555555555555555/fixed/README.md#sequence
- https://github.com/OpenTLV/opentlv-corpus/blob/5555555555555555555555555555555555555555/fixed/README.md#decode

## Through Probe

```sh
opentlv-probe run --corpus build/deps/opentlv-corpus --case fixed.flat.900001 --report build/finding-900001.json -- build/adapter/example-tlv-adapter
```

## Without the adapter

```c
etlv_config config = {1, ETLV_BIG_ENDIAN, 1, ETLV_BIG_ENDIAN};
etlv_sequence sequence;
etlv_status status = etlv_decode(&config, "", 0, &sequence);
/* Returns ETLV_TRUNCATED_TAG. The contract requires an empty sequence. */
```
````

### Report of TL-2026-901 to the library

The report goes to the `example-tlv` tracker after approval, titled
`Decode rejects empty input with 1-octet tag and length fields`.

````markdown example report TL-2026-901
## Summary

example-tlv 1.4.0 rejects an empty input as a truncated tag. Fixed TLV edition 1 accepts an empty input as an empty sequence.

## Affected version

| Field | Value |
| --- | --- |
| Implementation | `example-tlv` 1.4.0 at `1111111111111111111111111111111111111111` |
| Newest version checked | 1.4.0, the newest release |

## Expected behavior

An input of zero octets is the empty sequence, and a strict decode accepts it with no elements.

- https://github.com/OpenTLV/opentlv-corpus/blob/5555555555555555555555555555555555555555/fixed/README.md#sequence
- https://github.com/OpenTLV/opentlv-corpus/blob/5555555555555555555555555555555555555555/fixed/README.md#decode

## Observed behavior

`etlv_decode` returns `ETLV_TRUNCATED_TAG` for an empty input with 1-octet, big-endian tag and length fields.

## Steps to reproduce

```c
etlv_config config = {1, ETLV_BIG_ENDIAN, 1, ETLV_BIG_ENDIAN};
etlv_sequence sequence;
etlv_status status = etlv_decode(&config, "", 0, &sequence);
/* Returns ETLV_TRUNCATED_TAG. The contract requires an empty sequence. */
```

## Evidence

| Field | Value |
| --- | --- |
| Finding | TL-2026-901 |
| Discussion | https://github.com/OpenTLV/opentlv-testlab/issues/900001 |
| Classification | Confirmed defect, owned by the library |
| Check | `fixed.flat.900001/decode` |
| Definition digest | `sha256:6666666666666666666666666666666666666666666666666666666666666666` |
| Case | https://github.com/OpenTLV/opentlv-corpus/blob/5555555555555555555555555555555555555555/fixed/cases/fixed.flat.900001.json |
| Adapter | `example-tlv-adapter` 0.1.0 at `3333333333333333333333333333333333333333` |
| TestLab | `3333333333333333333333333333333333333333` |
| Probe | `4444444444444444444444444444444444444444` |
| Corpus | `5555555555555555555555555555555555555555` |
| Probe result | execution `completed`, verdict `fail`, `undeclared_limit` false, `support_conflict` false, exit code 3 |
| Observed | `{"outcome": "reject", "reason": "truncated.header.tag"}` |
| Report | `sha256:7777777777777777777777777777777777777777777777777777777777777777` |
| Run | https://github.com/OpenTLV/opentlv-testlab/actions/runs/900001/attempts/1 |
| Security review | no security impact, 2026-12-01 |

The review found that the rejection fails closed: no input is read, and no partial result is returned.

## About this report

This report comes from conformance testing with OpenTLV TestLab, which runs OpenTLV Corpus cases through OpenTLV Probe and an adapter for the implementation.
The expected behavior comes from the normative contract cited above, not from the behavior of other implementations.
The same templates and evidence standard apply to OpenTLV's own code.
A maintainer reviewed and approved this report, and a person sent it. Nothing in TestLab contacts maintainers automatically.
If you see a security impact that the review missed, please continue through your private security reporting channel.
If the analysis is wrong, please say so here. We will post a correction in this issue and keep the earlier text.
There is no deadline, and there will be no automatic reminders.
````

### Report of TL-2026-903 to TestLab

The adapter in TestLab owns this finding, so the report is an issue in
TestLab, with the same template as a report to an external library.

````markdown example report TL-2026-903
## Summary

The example-tlv adapter reports a 64 KiB input limit that its handshake does not declare. An adapter declares every implementation limit in its handshake.

## Affected version

| Field | Value |
| --- | --- |
| Implementation | `example-tlv` 1.4.0 at `1111111111111111111111111111111111111111` |
| Newest version checked | Adapter at TestLab `3333333333333333333333333333333333333333`, the newest commit |

## Expected behavior

The handshake declares the input size limit that example-tlv documents, 65,536 octets, so that Probe reports a larger input as a declared limit.

- https://github.com/OpenTLV/opentlv-probe/blob/4444444444444444444444444444444444444444/docs/adapter-protocol.md
- https://github.com/OpenTLV/opentlv-probe/blob/4444444444444444444444444444444444444444/docs/report.md

## Observed behavior

The handshake declares no input size limit. For an input of 65,537 octets, the adapter returns an `unsupported` response with the input size limit, and Probe sets `undeclared_limit`.

## Steps to reproduce

```c
etlv_config config = {1, ETLV_BIG_ENDIAN, 1, ETLV_BIG_ENDIAN};
etlv_sequence sequence;
etlv_status status = etlv_decode(&config, input, 65537, &sequence);
/* Returns ETLV_TOO_LARGE, as the example-tlv 1.4.0 documentation states. */
```

## Evidence

| Field | Value |
| --- | --- |
| Finding | TL-2026-903 |
| Discussion | https://github.com/OpenTLV/opentlv-testlab/issues/900003 |
| Classification | Undocumented behavior, owned by the adapter |
| Check | `fixed.flat.900003/decode` |
| Definition digest | `sha256:6666666666666666666666666666666666666666666666666666666666666666` |
| Case | https://github.com/OpenTLV/opentlv-corpus/blob/5555555555555555555555555555555555555555/fixed/cases/fixed.flat.900003.json |
| Adapter | `example-tlv-adapter` 0.1.0 at `3333333333333333333333333333333333333333` |
| TestLab | `3333333333333333333333333333333333333333` |
| Probe | `4444444444444444444444444444444444444444` |
| Corpus | `5555555555555555555555555555555555555555` |
| Probe result | execution `unsupported`, verdict `unsupported`, `undeclared_limit` true, `support_conflict` false, exit code 0 |
| Observed | `null` |
| Report | `sha256:9999999999999999999999999999999999999999999999999999999999999999` |
| Run | https://github.com/OpenTLV/opentlv-testlab/actions/runs/900003/attempts/1 |
| Security review | no security impact, 2026-12-04 |

The review found that the limit is enforced before parsing, and the input is rejected as a limit, not partially decoded.

## About this report

This report comes from conformance testing with OpenTLV TestLab, which runs OpenTLV Corpus cases through OpenTLV Probe and an adapter for the implementation.
The expected behavior comes from the normative contract cited above, not from the behavior of other implementations.
The same templates and evidence standard apply to OpenTLV's own code.
A maintainer reviewed and approved this report, and a person sent it. Nothing in TestLab contacts maintainers automatically.
If you see a security impact that the review missed, please continue through your private security reporting channel.
If the analysis is wrong, please say so here. We will post a correction in this issue and keep the earlier text.
There is no deadline, and there will be no automatic reminders.
````

### Correction of TL-2026-905 on the library report

TL-2026-905 was first reported to `example-tlv` as a library defect. The
library maintainers showed that the direct API reproduction passed the
wrong tag byte order, the same error that the adapter makes. The finding
was reclassified to the adapter, reopened, and reported in TestLab, and
this correction was posted on the library report.

````markdown example correction TL-2026-905
## Correction

This corrects the analysis in this report. The earlier text is kept as it was written.

| Field | Value |
| --- | --- |
| Finding | TL-2026-905 |
| Report corrected | https://example.org/example-tlv/issues/2 |
| Registry event | `reclassified`, seq 3, 2026-12-09 |
| Now reported at | https://github.com/OpenTLV/opentlv-testlab/issues/900006 |

## What was wrong

The report stated that "example-tlv 1.4.0 returns tag `3412` for the 2-octet little-endian tag octets `3412`, where the contract requires `1234`". Our direct API reproduction passed the big-endian tag order, the same error that the TestLab adapter makes. With the little-endian order of the case, example-tlv returns tag `1234`, as the contract requires.

## Evidence

The corrected program returns tag `1234` and value `aabbcc` with example-tlv 1.4.0 at `1111111111111111111111111111111111111111`. The adapter at TestLab `3333333333333333333333333333333333333333` passes the big-endian order, which explains the Probe observation.

## Effect on this report

The defect is in the TestLab adapter, not in example-tlv. This report needs no change in example-tlv; please close it. Thank you for checking the reproduction.
````

## Checks

The `reporting-tests` pre-commit hook runs
`python -m unittest discover -s tests -p test_reporting.py`, which the
`quality` CI job runs with the other hooks. The tests read the fenced
blocks of this guide whose info string is `markdown template <name>` or
`markdown example <name> <finding ID>`, and check that:

- the reproduction, report, and correction templates exist, and keep each
  placeholder on one line;
- each example contains every template line without a placeholder, in the
  same order, so every report has the same sections and fixed statements;
- each example has the template's fields in the same order and no
  placeholder left in them;
- each identity, revision, check, digest, case link, Probe result,
  observation, evidence, classification, issue, security review, and
  registry event in an example equals the value in the synthetic registry
  record that it names.

The tests also check that the correction sequence of
[corrections](#corrections) passes the registry check, and that it fails
when the earlier report is dropped or the finding is reported again without
being reopened.

The `findings-workflow` CI job fills in the minimal reproduction template
from a synthetic record and the evidence of a Probe run, and checks it with
the same rules; see [findings workflow verification](findings-workflow.md).

## Limits

- The checks cover only the templates and synthetic examples in this guide.
  Real reports are in other trackers, and no check reads them.
- The checks cannot judge whether a report is neutral, minimal, or right.
  The approver reviews each report before it is sent.
- An owner's issue form can order the fields differently from the template.
- With one maintainer, the person who reports, reviews, and approves is the
  same; see [roles](triage.md#roles).

[security policy]: https://github.com/OpenTLV/opentlv-testlab/security/policy
[OpenTLV/opentlv]: https://github.com/OpenTLV/opentlv/issues
[OpenTLV Corpus]: https://github.com/OpenTLV/opentlv-corpus/issues
[OpenTLV Probe]: https://github.com/OpenTLV/opentlv-probe/issues
