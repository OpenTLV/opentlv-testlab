<!--
SPDX-FileCopyrightText: 2026 Marek Cingel
SPDX-License-Identifier: MIT
-->

# Findings workflow verification

The `findings-workflow` check verifies the complete findings and
known-defect workflow end to end, with synthetic, non-security evidence. It
runs the pinned Probe command line on checks of the pinned Corpus, with
Probe's own scripted stub adapter in place of an adapter, and applies
TestLab's [triage](triage.md), [findings registry](findings-registry.md),
[minimal reproduction](reporting.md#minimal-reproduction),
[Bugs and Findings report](findings-registry.md#bugs-and-findings-report),
and [known-defect declarations](known-defects.md) to the evidence of each
run. It keeps the evidence as a public artifact of the hosted run.

The check adds no runner, evaluator, or adapter. Probe decides every
verdict, disposition, declaration outcome, and exit code;
[`tests/findings_workflow.py`](../tests/findings_workflow.py) only compares
them with the expected ones. No real library runs, and no observation
describes a real defect.

## What is synthetic

| Part | Value |
| --- | --- |
| Implementation | The fictional `example-tlv` 1.4.0 at `1111111111111111111111111111111111111111`, the identity of the [synthetic fixtures](findings-registry.md#synthetic-fixtures). The stub declares it in its handshake |
| Adapter | `stub-adapter` 0 at the pinned Probe commit: `tests/stub_adapter.py` of the Probe checkout in `scripted` mode. It answers each request with the response scripted for its subject, and any other request as a bad request |
| Checks | Three checks of the pinned Corpus, selected with `--case`. The stub returns the expected result of each case, read from its case file, unless a stage scripts a mismatch |
| Mismatches | Scripted observations that contradict the case, listed below |
| Record | `TL-YYYY-001`, with the year of the run, in `build/findings-workflow/findings/`. It exists only in the evidence of the run |
| Issues and the fix | `https://github.com/OpenTLV/opentlv-testlab/issues/900101` (discussion), `issues/900102` (report), and `pull/900103` (fix), numbers that identify nothing real |
| Decisions | The security review, the disclosure approval, the report, and each history event name the maintainer, and their reasons start with `Synthetic:`. The script makes them; no person reviewed them |

| Check | Case | Expected result | Scripted mismatch |
| --- | --- | --- | --- |
| `fixed.flat.000008/decode` | A 2-octet little-endian tag field, input `34120003aabbcc` | Accept tag `1234` with value `aabbcc` | The tag in big-endian order, `3412`, as an adapter defect. In the changed stage, also the value in reverse order, `ccbbaa` |
| `fixed.flat.000001/decode` | Empty input | Accept the empty sequence | A rejection as `truncated.header.tag`, as a new finding |
| `fixed.flat.000012/decode` | Input shorter than the tag field | Reject as `truncated.header.tag` | None; it passes in every stage |

The registry, `known-defects.json`, and the committed
[Bugs and Findings report](bugs-and-findings.md) never contain this
evidence.

## Stages

Each stage is one Probe run with the declarations of that stage, followed
by the TestLab steps that a maintainer takes after such a run:

| Stage | Declarations | The stub observes | Probe result | TestLab step |
| --- | --- | --- | --- | --- |
| `01-new` | None | The tag defect | `fail`, `unresolved`; exit code 3, `unresolved-mismatch` | Screen the observation: no security impact |
| `02-reproduction` | None | The tag defect, with only its case selected | The same observation; exit code 3 | Record the finding as a confirmed defect owned by the adapter, with both observations. Fill in the minimal reproduction. Report it in TestLab and add the `reported` event. Write a declaration that copies the observation, and check it |
| `03-tolerated` | The declaration | The tag defect | `fail`, `known`, declaration `matched`; exit code 0 | None. The check keeps its `fail` verdict and its evidence |
| `04-new-beside-known` | The declaration | The tag defect and the empty-input rejection | The declared check `known`, the new one `unresolved`; exit code 3 | A known finding does not hide a new one. The new one goes through triage from the start |
| `05-changed` | The declaration | The changed observation | `fail`, `unresolved`, declaration `stale` (`observation-changed`); exit code 1, `stale-declaration` and `unresolved-mismatch` | Add the observation with an `updated` event. Review a declaration of the new observation |
| `06-redeclared` | The new declaration | The changed observation | `fail`, `known`, declaration `matched`; exit code 0 | None |
| `07-fixed` | The new declaration | The expected result | `pass`, declaration `stale` (`passed`); exit code 1, `stale-declaration` | Remove the declaration |
| `08-declaration-removed` | None | The expected result | Every check `pass`; exit code 0 | Record the fix with this run as regression evidence. Render the report |

Every run checks that:

- the report is valid against the pinned report schema and Probe's report
  check;
- its exit code is the process exit code, and its reproduction command and
  selection are those of the stage;
- it records the declaration document of the stage unchanged, with its
  SHA-256;
- its session names the synthetic implementation and the stub, so no
  evidence names a real library;
- the CI result and reasons, the verdict and disposition of each check,
  and the outcome of each declaration are the expected ones, and the
  `known` and `unresolved` counts add up to `fail`.

The `tolerated` and `redeclared` stages also check that the declaration
changed only the disposition and the declaration of the declared check,
compared with the stage before it without a matching declaration.

The TestLab steps use the code of the repository:

- **Registry.** After each change, the record passes the
  [registry check](findings-registry.md#checks), with the rules for IDs and
  file names, of `scripts/findings.py`.
- **Reproduction.** The script fills in the
  [minimal reproduction template](reporting.md#minimal-reproduction) of
  `docs/reporting.md` from the record and the case, and checks that it
  keeps every fixed line and field of the template in order and no
  placeholder, with the helpers of the reporting tests.
- **Declarations.** Each declaration passes the
  [TestLab rules](known-defects.md#testlab-rules) of
  `scripts/known_defects.py`, with the synthetic implementation in place
  of the pinned one. After the `fixed` event, the declaration of the fixed
  finding fails with `finding-status`, and the empty document passes.
- **Report.** `scripts/findings.py` renders the Bugs and Findings report of
  the final record, which lists it as a fixed confirmed defect with every
  history event.

The script stops at the first result that differs from the expected one,
and the job fails.

## Evidence

Open the run summary of the `findings-workflow` job. The summary shows the
table of the stages, as Probe reported them. Download
`findings-workflow-<run ID>-<attempt>` for the evidence:

| File | Contents |
| --- | --- |
| `summary.md` | The revisions and the table of the stages |
| `handshake.json` | The handshake that the stub writes |
| `NN-<stage>/known-defects.json` | The declaration document of the stage |
| `NN-<stage>/responses.json` | The responses that the stub returns |
| `NN-<stage>/report.json` | The original Probe report, version 2 |
| `NN-<stage>/probe-stderr.txt` | The standard error of Probe |
| `findings/TL-YYYY-001.json` | The final synthetic record |
| `reproduction.md` | The filled-in minimal reproduction |
| `bugs-and-findings.md` | The Bugs and Findings report of the final record. Its link to the registry guide resolves only in a checkout |

The `evidence.run` of each observation in the record is the URL of the
hosted run attempt. A local run records only the SHA-256 of each report.

## Public artifact handling

The artifact is public, like every artifact of a public run; see
[public CI evidence](triage.md#public-ci-evidence). It may contain only:

- the cases of the pinned, public Corpus snapshot, as the Probe reports
  record them;
- the synthetic handshake, responses, declarations, record, reproduction,
  and report that the script writes;
- the Probe reports and their standard error.

The job runs with a read-only token, without persisted checkout
credentials, and with no secret. Before the upload,
`python tests/findings_workflow.py check-artifact` checks that
`build/findings-workflow/` holds only the files listed above, as regular
UTF-8 text files, and no GitHub token or private key. The upload step runs
only when that check passes. After a failed stage, the directory holds the
files of the stages before it, which pass the check and are uploaded for
the investigation. A successful run also requires every file to be
present.

This job never handles a real finding. A real observation follows the
[decision workflow](triage.md#decision-workflow), private first. Evidence of
`fixed-e2e` is described in [continuous integration](ci.md#fixed-tlv-conformance).

## Run it locally

Check out the pinned Probe and Corpus in `build/deps/`, install the pinned
Probe package in an activated virtual environment, and run the
compatibility check, as steps 1 to 3 of the
[clean-checkout build](dependencies.md#build-from-a-clean-checkout)
describe; no native build is needed. Then run from the repository root:

```sh
rm -rf build/findings-workflow
python tests/findings_workflow.py
python tests/findings_workflow.py check-artifact
```

The script refuses to start when `build/findings-workflow/` exists, so
that evidence of earlier runs is never mixed in.

## Limits

- The stub stands in for an adapter and an implementation, so the check
  verifies TestLab's tools and Probe's policy, not the OpenTLV adapter.
  `fixed-e2e` runs the real adapter and the complete dataset.
- The scenario covers one confirmed adapter defect through its whole
  lifecycle. The other classes, owners, and corrections are covered by the
  [synthetic fixtures](findings-registry.md#synthetic-fixtures) and the
  tests of the registry, report, reporting, and declaration checks.
- It covers the declaration outcomes `matched`, `stale` with the causes
  `observation-changed` and `passed`, and no declaration. A revised
  definition digest and missing evidence need a changed Corpus case or an
  unjudged check, and are covered only by Probe's own tests.
- TestLab's declaration rules accept a declaration that copies any failed
  observation of its record. A declaration of an earlier observation of a
  changed finding therefore still passes them; only a Probe run reports it
  as `stale`, as the `changed` stage shows.
- The script makes the human decisions of the workflow. No check can judge
  whether a real security review, approval, or classification is right.
- The record takes the year and date of the run in UTC.
- The check is not required for merge; see
  [merge gating](ci.md#merge-gating).
