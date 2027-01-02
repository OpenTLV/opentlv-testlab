<!--
SPDX-FileCopyrightText: 2026 Marek Cingel
SPDX-License-Identifier: MIT
-->

# Migrating to TestLab 0.3.0

TestLab 0.3.0 moves to the release-scoped Corpus and Probe protocol 2. This is
a **breaking change** if you maintain an adapter, read TestLab reports, or keep
known-defect declarations. No command, adapter or file format accepts both the
old and the new set of pins.

**Status.** 0.3.0 is not released. The new pins are on `main`; see
[before the release](#before-the-release).

## Stay or move

You do not have to move. The tag `v0.2.0` and its pins do not change. Take one
complete column, because the [pin check](dependencies.md#compatibility-check)
rejects a mixture:

| | Stay: TestLab `v0.2.0` | Move: TestLab `main`, later 0.3.0 |
| --- | --- | --- |
| Corpus | 0.2.0, `ec448c7021138d6cb1159bcf07990ad88a4dead6` | `44a0a7e36f51ed8c184e5421658b55aca58b0a82` |
| Probe | 0.1.0, `e216e60f4790777e44b1ae5d013dd9c90da312bf` | `45acf36b596d3ef0c4b5e8357dbc1f8d72c0750f` |
| Adapter protocol | 1 | 2 |
| Report version | 2 | 5 |
| Known-defect declarations | Version 1 | Version 2 |
| Fixed TLV format | `urn:opentlv:corpus:standard:fixed:1` | `urn:opentlv:corpus:standard:fixed` |
| Strict sequence decode | 282 checks | 410 checks |

Both Probe revisions have the package version `0.1.0`, so check the commit, not
the version. The pins of OpenTLV, its candidate and the external libraries are
the same in both columns. [`pins.json`](../pins.json) has every digest.

## Steps

Start with a new clone and a new Probe environment, and follow the
[clean-checkout build](dependencies.md#build-from-a-clean-checkout). Then update
what you maintain:

### Commands

- **Select the request.** Add
  `--request urn:opentlv:corpus:standard:fixed flat decode strict sequence` to
  `opentlv-probe run` and `select`. Without it, Probe selects all 1,596 checks
  of the 14 requests. The full TestLab runs also select the
  [strict lookups](fixed-execution.md) since #76.
- **Name the run.** `tests/fixed_evidence.py --candidate reader` is now
  `--run candidate-reader`, and `cursor` changes in the same way. The other runs
  have [names](fixed-execution.md#evidence-of-each-run) too.

### Adapters

- **Negotiate protocol 2** and use format identities without a number.
- **Declare each request separately.** An entry of `standards` now has one rule
  set in `rules` and one complete `request` with `operation`, `strictness` and
  `view`. The lists `rules` and `requests` are gone:

  ```json
  {"ref": "urn:opentlv:corpus:standard:fixed", "rules": "flat",
   "request": {"operation": "decode", "strictness": "strict", "view": "sequence"},
   "capabilities": [], "configurations": {}}
  ```

- **Never derive support.** Reading does not imply writing, and `strict` does not
  imply `valid-input`. See [declare support](development.md#declare-support).

### Reports

- **Read version 5.** It names the Corpus snapshot and the format of each check,
  and counts the results of each request in `groups`.
- **Do not convert old reports.** Keep each one with its own pins. Compare an old
  and a new run by check ID with the
  [baseline](pre-migration-baseline.md#old-and-new-checks), because every
  definition digest changed.

### Known-defect declarations

- **Review each defect again.** `known-defects.json` was empty in 0.2.0 and still
  is. If you keep declarations of your own, observe the defect with the new pins.
  Then write a version 2 declaration with the new digest, the `descriptor` and
  the `snapshot_sha256`, as [known defects](known-defects.md#add-a-declaration)
  describes. Never copy an old one to a new digest.

## Reproduce an earlier run

Use a separate clone, so that the two toolchains never mix:

```sh
git clone --branch v0.2.0 https://github.com/OpenTLV/opentlv-testlab.git testlab-0.2.0
```

Follow the documentation and `pins.json` of that tag. For the runs of the first
release, use the tag `v0.1.0` in the same way. The
[baseline](pre-migration-baseline.md#reproduce-the-baseline) links the commands
for each adapter and gives the SHA-256 of each original report.

## What was verified

On 2026-12-29, TestLab `c1da7b13c94c08f590ef7da1a408e6557461e594` was verified
with the new pins. **Every check that an adapter supports passed in its scope.**
The counts are per run, so do not add them up:

| Run | Library revision | Scope | Platform | Result |
| --- | --- | --- | --- | --- |
| OpenTLV Reader, release | `63cde84f5b7f7f45785e29eff58e30c5bb7caf4c` | Full, 410 | Linux | 410 passed: 317 accepted, 93 rejected |
| OpenTLV Reader, candidate | `4199cd2d13070e3ee3ce630dca1765c8b76bcd26` | Full, 410 | Linux, local only | 410 passed |
| OpenTLV cursor, candidate | `4199cd2d13070e3ee3ce630dca1765c8b76bcd26` | Full, 410 | Linux, local only | 410 passed |
| tlv-rs 0.3.0 | `6025be27a44034b04328d2ed4f9d7fd1ad00e22d` | Full, 410 | Linux, Windows | 226 passed, 184 unsupported |
| go-tlv 1.1.0 | `3a2f172ef9ac7d2f91f043a81d1b48fbf803e68d` | Smoke, 4 | Linux hosted, Windows local | 3 passed, 1 unsupported |
| tlv-codec 0.2.3 | `sha256:e5e9b864741e2d262612049c230bac9b5395cd32b912ae1e29fb9ef33ecb8ee4` | Smoke, 4 | Linux, Windows | 3 passed, 1 unsupported |

A smoke run is not evidence for the other checks that its adapter declares.
[go-tlv](go-tlv.md#runtime-coverage) and
[tlv-codec](tlv-codec.md#compatibility-mismatch) reject some valid inputs outside
that scope.

### Hosted runs

All jobs passed on `main` at that commit: [Quality], [Workflow analyzers],
[Fixed TLV conformance] and [Findings workflow]. The direct uttlv and
Jhuster/TLV Java experiments also reproduced their records, but have no Probe
verdict. The artifacts of the Fixed TLV run expire on 2027-03-29:

| Artifact | SHA-256 of the report |
| --- | --- |
| `fixed-e2e-52557983657-1` | `72744ea8692708bc36db91e20924cd1377eb210e0946b3989110eddf3028dea3` |
| `tlv-rs-ubuntu-24.04-52557983657-1` | `b26a002e577f4f5a7725fedc3240ba63b3bcefb7a5abb24d9e08402fe2118b7d` |
| `tlv-rs-windows-2022-52557983657-1` | `473952b7983cde914683cd8c1571a298c79f790c21b2833ee48cd536d9d7f317` |
| `go-tlv-ubuntu-24.04-52557983657-1` | `3b6bb549d12c81ad89baacf9297e8cdf65220fccd028673096d3e9eb730eb990` |
| `tlv-codec-ubuntu-24.04-52557983657-1` | `5c572d3f392a6416f20e4395e7078a946c82f206f6b555bfde48dfaaa8e78a16` |
| `tlv-codec-windows-2022-52557983657-1` | `2126bba8239dc31b2da9951d1a05406930121c73b1c68cd3871314fcdbb29a32` |

### Clean checkouts

Two new clones built the adapters again from the pins. Where a hosted report
exists, the local check records equal it:

| Platform | Adapters | Tools |
| --- | --- | --- |
| Linux (WSL) | OpenTLV release and candidate, tlv-rs, tlv-codec | GCC 15.2.0, Rust 1.88.0, Python 3.14.4 |
| Windows | tlv-rs, tlv-codec, go-tlv | Rust 1.88.0, Go 1.27.5, Python 3.11.9 |

The commands are in the
guides of [OpenTLV](fixed-execution.md), [tlv-rs](tlv-rs.md#reproduce-the-runs),
[go-tlv](go-tlv.md#reproduce-the-protocol-checks) and
[tlv-codec](tlv-codec.md#reproduce-the-protocol-checks).

On Linux, the [dependency test](../tests/dependency_checks.py) rejected old and
mixed pins, and the [evidence tests](../tests/test_fixed_evidence.py) rejected
swapped, stale and incomplete reports.

### Earlier evidence

- The tags `v0.1.0-rc.1`, `v0.1.0` and `v0.2.0` name the same tag objects on
  GitHub and in an earlier clone.
- The assets of release 0.2.0 match their `SHA256SUMS`, and the retained reports
  match the hashes in the [baseline](pre-migration-baseline.md#where-the-reports-are).
- All 282 checks of 0.2.0 are still selected with the same meaning. None was
  removed.

### Criteria of the migration

| Criterion of [#95] | Evidence |
| --- | --- |
| A clean checkout verifies the new pins, and old or mixed ones fail early | [Clean checkouts](#clean-checkouts), #99 |
| Each adapter has reproducible evidence, reconciled with the previous pins | [Results](#what-was-verified), [old and new checks](pre-migration-baseline.md#old-and-new-checks), #98 |
| Tests catch lost checks, swapped reports, stale declarations, wrong snapshots and unsupported configurations | [Evidence of each run](fixed-execution.md#evidence-of-each-run), #100 |
| Local and hosted verification passes, and release evidence records revisions, commands and scope | [Hosted runs](#hosted-runs), [release assets](releasing.md#release-assets), #100 |
| The changelog and a guide show how to move or stay | This guide and the [changelog](../CHANGELOG.md), #101 |

## Before the release

Publishing 0.3.0 is a separate decision of the maintainer. These points are open:

- **Pins.** Neither Corpus nor Probe has released the new contract. Decide whether
  0.3.0 ships with the two commits or waits for their releases. A new pin needs a
  new verification.
- **Candidate.** The results above belong to one commit. The release candidate
  needs its own [Full CI](ci.md#full-ci) run, which supplies the release evidence.
- **Changelog and rehearsal.** Add the dated `0.3.0` section and
  [rehearse the release](releasing.md#without-publishing) with `publish` off. A
  local build of the assets from the hosted evidence passed on 2026-12-29.

## Follow-up work

The migration adds no adapter and no operation. The issues below still name Corpus
editions. In the new contract, they use these requests. The pin already contains
the checks, but at the migration no TestLab adapter declared these requests, except the
strict sequence decode:

| Issue | Request | Checks at the pin |
| --- | --- | ---: |
| #76, results for each request | The strict decode and the strict lookups | 698 |
| #77, [uttlv](uttlv.md) | `lookup`, `strict`, `last` | 96, of which 66 have its configurations |
| #78, [Jhuster/TLV Java](jhuster-tlv.md) | `lookup`, `strict`, `last` | 96, of which 12 have its configuration |
| #80, OpenTLV Readers and Documents | `decode`, `strict`, `sequence` | 410 |
| #80, OpenTLV Documents | `lookup`, `strict`, `first` | 96 |
| #80, OpenTLV Writers | `encode`, `strict`, `sequence` | 82 |
| #86, more external libraries | Decided for each library | |
| #92, tlv-rs and tlv-codec encoders | `encode`, `strict`, `sequence` | 82 |
| #93, round trips | `decode-encode`, `strict`, `sequence` | 62 |
| #93, round trips | `encode-decode`, `strict`, `sequence` | 62 |
| #94, [Jhuster/TLV C](jhuster-tlv.md) | `lookup`, `valid-input`, `first` | 68, of which 6 have its configuration |
| #96, all occurrences | `lookup`, `strict`, `all` | 144 |
| #96, all occurrences | `lookup`, `valid-input`, `all` | 95 |

The counts include configurations that a library may not support. #76 did not
have to change the Corpus pin. It added the
[results of each request](request-results.md), and the full runs now also select the
strict lookups, so the 410 checks of the results above are 698 in a new run. Each new adapter needs its own reviewed run in the
[evidence check](fixed-execution.md#evidence-of-each-run).

[#95]: https://github.com/OpenTLV/opentlv-testlab/issues/95
[Quality]: https://github.com/OpenTLV/opentlv-testlab/actions/runs/52557983799
[Workflow analyzers]: https://github.com/OpenTLV/opentlv-testlab/actions/runs/52557983714
[Fixed TLV conformance]: https://github.com/OpenTLV/opentlv-testlab/actions/runs/52557983657
[Findings workflow]: https://github.com/OpenTLV/opentlv-testlab/actions/runs/52557984181
