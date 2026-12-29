<!--
SPDX-FileCopyrightText: 2026 Marek Cingel
SPDX-License-Identifier: MIT
-->

# Known-defect declarations

[`known-defects.json`](../known-defects.json) lists the reviewed known
defects that the [Fixed TLV conformance](ci.md#fixed-tlv-conformance) run
passes to Probe with `--known-defects`. A declaration lets Probe tolerate
exactly one confirmed defect in the CI result, so that a known defect does
not hide a new one. It never changes the evidence: the check keeps its
`fail` verdict, its observation, and its differences, and the report
records the finding as `known` instead of `unresolved`.

The file is a document of the
[Probe known-defect declaration contract][contract], version 2, at the
pinned Probe revision. Probe reads, validates, and matches it, and decides
the CI result. TestLab adds no runner, no evaluator, and no matching of its
own: it decides only which findings are declared, and checks that each
declaration copies the evidence of a reviewed registry record exactly.

The document has no declarations yet. The
[findings registry](findings-registry.md) has no records, and OpenTLV
passes every check of the pinned dataset.

## Responsibilities

| Part | Owns |
| --- | --- |
| [Findings registry](findings-registry.md) | The confirmed defect, its triage, security review, disclosure approval, and the Probe check observation that the declaration copies |
| `known-defects.json` | The decision to tolerate the defect in CI, and the review of that decision |
| [`scripts/known_defects.py`](../scripts/known_defects.py) | TestLab's rules: each declaration matches its record and the pins exactly |
| Probe, at the [pinned revision](dependencies.md#probe-contracts) | The contract, the validation of the document, matching, the outcome of each declaration, the disposition of each finding, and the exit code |
| Corpus | Expectations, check IDs, and definition digests. A declaration never changes an expectation |

## Declarations

Each declaration has the members of the [contract][contract declarations].
TestLab fills them from the registry record of the finding:

| Member | Value |
| --- | --- |
| `finding` | The registry ID of the record, such as `TL-2026-001` |
| `implementation` | The `implementation` of the failed Probe check observation in the record: `name`, `version`, and `revision` |
| `check_id`, `digest` | The check ID and definition digest of that observation |
| `observation` | The canonical observation of that observation, unchanged |
| `review` | `status` `reviewed`, the GitHub logins of the `reviewers`, and the `date` of the review of the declaration |
| `required` | `true` |
| `descriptor` | The request of the failed check: format, rule set, operation, strictness and view |
| `snapshot_sha256` | The digest of the Corpus snapshot in the report of the reviewed run, which `pins.json` pins |

```json
{
  "schema": "urn:opentlv:probe:schema:known-defects:2",
  "declarations": [
    {
      "finding": "TL-2026-001",
      "implementation": {"name": "OpenTLV", "version": "0.2.0", "revision": "63cde84f5b7f7f45785e29eff58e30c5bb7caf4c"},
      "check_id": "fixed.flat.000012/decode",
      "digest": "sha256:4dba7f2e983466e3b72600eda91c7953c083fa08ae7589c382f8dafb2bc57204",
      "observation": {"outcome": "accept", "elements": []},
      "review": {"status": "reviewed", "reviewers": ["marekcingel"], "date": "2026-12-16"},
      "required": true,
      "descriptor": ["urn:opentlv:corpus:standard:fixed", "flat", "decode", "strict", "sequence"],
      "snapshot_sha256": "2e30ad1ce2bd0596019718ac2a226f7b674182c43242f9c25e91e9e0e2cdae5f"
    }
  ]
}
```

This example is fictional. OpenTLV rejects the truncated input of
`fixed.flat.000012` as the case expects, and `TL-2026-001` does not exist.

Every TestLab declaration is required. TestLab runs exact pinned revisions,
so a declared defect that is no longer observed means that the
declarations are out of date. A proposed declaration tolerates nothing, so
TestLab does not supply one.

## Checks

### TestLab rules

The `known-defects` pre-commit hook runs:

```sh
python scripts/known_defects.py check
```

It first runs the [registry check](findings-registry.md#checks), and checks
no declaration while the registry has a problem. Then it checks each
declaration. Problems are printed on standard error as
`<location>: <code>: <message>`, such as
`known-defects.json#/declarations/0: evidence: ...`, and the command exits
with status 1.

| Code | Rule |
| --- | --- |
| `json` | The document is UTF-8 JSON without duplicate members |
| `document` | The document has only `schema` and a `declarations` array, and `schema` is the known-defect identity that `pins.json` pins |
| `declaration` | Each declaration has exactly the members of the contract, in the forms that the contract requires |
| `review` | The review is `reviewed`, names one or more distinct reviewers, and has a valid date |
| `required` | The declaration is required |
| `implementation` | The implementation is a pinned implementation: OpenTLV at the version and commit of `pins.json` |
| `descriptor` | The descriptor is the strict sequence decode, the only request that the run judges |
| `snapshot` | `snapshot_sha256` is the snapshot digest of `pins.json` |
| `duplicate` | No two declarations name the same implementation and check ID |
| `finding` | `finding` is the ID of a record in the registry |
| `finding-class` | The record is a confirmed defect owned by the library or the adapter. A Corpus, Probe, or TestLab configuration defect is fixed at its owner, never declared |
| `finding-status` | The record is `open` or `reported`. A fixed or closed finding has no declaration |
| `evidence` | The record has a Probe check observation with the execution status `completed`, the verdict `fail`, and exactly the implementation, check ID, definition digest, and canonical observation of the declaration |
| `review-date` | The review is not earlier than that observation or the `recorded` event of the record |

The comparison of observations uses canonical JSON, as Probe does: the
order of members carries no meaning, and `true` never equals `1`. The
check evaluates no Probe check and never contacts a service.

The `known-defects-tests` hook runs
`python -m unittest discover -s tests -p test_known_defects.py`. The tests
derive a reported confirmed defect from the
[synthetic fixtures](findings-registry.md#synthetic-fixtures), check that an
exact declaration passes, and that each rule above fails with its code.
The `quality` CI job runs both hooks.

### Pinned Probe contract

The `quality` job does not install Probe. The `fixed-e2e` job runs the same
tests with the pinned Probe package installed and
`OPENTLV_TESTLAB_REQUIRE_PROBE=1`, so that the tests that read
`known-defects.json` and a synthetic declaration with Probe's own reader
cannot be skipped there. Probe then reads the document again for the run,
and refuses an invalid one as command-line misuse, exit code 2, before it
starts the adapter.

### Evidence of the run

The [evidence check](../tests/fixed_evidence.py) of `fixed-e2e` validates
report version 5 against the pinned schema, and its declaration references
with Probe's report check. It then checks that:

- the report records `known-defects.json` with the pinned schema identity,
  the SHA-256 of the committed file, and its declarations unchanged;
- every failed check is `known` or `unresolved`, every other check has no
  disposition, and the `known` and `unresolved` counts add up to `fail`;
- the declarations for the tested library are exactly those reviewed for the
  [entry point](#entry-points) of the run;
- the declaration of every `known` check is reviewed and names exactly its
  implementation, check ID, digest, request, snapshot and observation;
- every declaration for the tested implementation is `matched`. A stale
  declaration or one without evidence fails the check;
- no check fails without a matching declaration.

It never decides an outcome or a disposition itself.

### Entry points

Probe matches a declaration by the implementation, check ID and digest, not by
the adapter. Two adapters of the same library revision would therefore share an
exemption that was reviewed for only one of them. TestLab prevents this for each
run in the [evidence check](../tests/fixed_evidence.py):

- `declarations` names the document that the run passes to Probe. The report must
  record exactly this file.
- `known` lists the finding and check ID of every declaration that was reviewed
  for this entry point. Another declaration for the library fails the check, even
  if Probe exits 0. The `fail` verdict stays in the report.

If a defect affects only one entry point, give the others their own document
without the declaration. Reuse a declaration only after reviewing it for each
entry point, and never invent a library revision to separate them.

### End-to-end verification

The `findings-workflow` check takes a synthetic finding through each row of
the [effect on the run](#effect-on-the-run) with the pinned Probe, except
the revised digest and missing evidence: a new and a known finding, a
changed observation, a fixed defect, and the removal of its declaration.
Each declaration of the scenario first passes the TestLab rules. See
[findings workflow verification](findings-workflow.md).

## Effect on the run

The [contract][contract outcomes] decides the outcome of each declaration
and the CI result. For a TestLab declaration, which is reviewed and
required:

| The run observes | Declaration | Check | Probe exit code |
| --- | --- | --- | --- |
| A failed check without a declaration | None | `fail`, `unresolved` | 3 |
| Exactly the declared observation | `matched` | `fail`, `known` | 0, unless another reason fails the run |
| Another observation of the declared check | `stale`, `observation-changed` | `fail`, `unresolved` | 1 |
| The declared check passes | `stale`, `passed` | `pass` | 1 |
| The declared check is unsupported, not applicable, or an error | `missing-evidence` | As evaluated | 1 |
| A revised definition digest of the case | `stale`, `digest-changed` | As evaluated | 1 |

Exit code 1 for a stale declaration or missing evidence is not a
conformance regression. The report keeps every verdict, including the
`pass` of a fixed defect: the declarations no longer describe the
implementation, and the pull request that caused it must update them.
Execution errors, unsupported checks, support conflicts, and zero judged
checks are never tolerated.

## Add a declaration

1. Record the finding in the [findings registry](findings-registry.md) as a
   confirmed defect of the library or the adapter, with the failed Probe
   check observation at the pinned revisions. Only a finding whose security
   review found no security impact and whose publication is approved is in
   the registry. A declaration is public as soon as its pull request is
   opened.
2. Copy the implementation, check ID, definition digest, and observation of
   that observation into a new declaration, with the record ID as
   `finding`. Copy the observation from the Probe report or the record
   unchanged; do not retype it.
3. Review that the declaration states the defect, not a desired result,
   and record the reviewers and the date. Add its finding and check ID to
   `known` of each run whose [entry point](#entry-points) was reviewed.
4. Run the [local checks](development.md#run-the-local-checks), and open a
   pull request that links the discussion issue of the finding.

Add declarations only for defects that the run should tolerate. A
confirmed defect without a declaration keeps failing the run with exit
code 3.

## Update or remove a declaration

- **Fixed defect.** The pull request that appends the `fixed` event to the
  record removes the declaration. The `finding-status` rule fails until it
  does.
- **Closed or reclassified finding.** Remove the declaration when the
  record is closed, or reclassified to another class or owner.
- **New pin of the library.** A new OpenTLV pin fails the `implementation`
  rule for every declaration. Run the new revision, add the observation of
  each defect that remains to its record with an `updated` event, and
  review a declaration for the new identity. Remove the declarations of
  defects that no longer occur.
- **New Corpus or Probe pin.** A revised definition digest makes a
  declaration stale, and a new snapshot fails the `snapshot` rule. Confirm
  the defect against the new definition, add the observation to the record,
  and review the declaration with the new digests. Never copy an old
  declaration to a new definition. A new contract version needs a new pin and a new document.

A change to a declaration is a new decision: record a new review, as the
contract requires.

## Limits

- The check cannot judge whether a review was independent or whether a
  finding was right to declare. The maintainer reviews both in the pull
  request.
- With one maintainer, the reviewer of a declaration is also the
  triager, security reviewer, and approver of its finding; see
  [roles](triage.md#roles).
- Only the OpenTLV library is pinned, so only its declarations pass the
  `implementation` rule. Another implementation needs its own pin first.
- The `fixed-e2e` check is not required for merge; see
  [merge gating](ci.md#merge-gating).

[contract]: https://github.com/OpenTLV/opentlv-probe/blob/45acf36b596d3ef0c4b5e8357dbc1f8d72c0750f/docs/known-defects.md
[contract declarations]: https://github.com/OpenTLV/opentlv-probe/blob/45acf36b596d3ef0c4b5e8357dbc1f8d72c0750f/docs/known-defects.md#declarations
[contract outcomes]: https://github.com/OpenTLV/opentlv-probe/blob/45acf36b596d3ef0c4b5e8357dbc1f8d72c0750f/docs/known-defects.md#outcome-of-a-declaration
