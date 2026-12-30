<!--
SPDX-FileCopyrightText: 2026 Marek Cingel
SPDX-License-Identifier: MIT
-->

# Evidence baseline before the Corpus migration

This record fixes what TestLab 0.2.0 verified before [#95] moves it to the
release-scoped Corpus. Use it to tell a changed Corpus from a changed adapter
when you review the migrated runs.

**All 282 baseline checks exist in the new Corpus snapshot with the same
meaning.** Their digests changed only because the schema and format
identities lost their numbers. The new snapshot adds 1,314 checks and removes
none.

[`checks.tsv`](evidence/pre-migration/checks.tsv) lists every baseline check
with its old and new definition digest and its result for each run.

## Pins

The baseline is TestLab `v0.2.0` at `4df6e1d365b73666fea8c0e2f13b3bdcfe1b3a0e`.
Its [`pins.json`](https://github.com/OpenTLV/opentlv-testlab/blob/v0.2.0/pins.json)
has the archive digests and the digest of every Probe contract file.

| Component | Version | Revision |
| --- | --- | --- |
| Corpus | 0.2.0 | `ec448c7021138d6cb1159bcf07990ad88a4dead6` |
| Probe | 0.1.0, protocol 1, report schema 2, declaration contract 1 | `e216e60f4790777e44b1ae5d013dd9c90da312bf` |
| OpenTLV release | 0.2.0 | `63cde84f5b7f7f45785e29eff58e30c5bb7caf4c` |
| OpenTLV candidate | 0.2.0 | `4199cd2d13070e3ee3ce630dca1765c8b76bcd26` |
| tlv-rs | 0.3.0 | `6025be27a44034b04328d2ed4f9d7fd1ad00e22d` |
| go-tlv | 1.1.0 | `3a2f172ef9ac7d2f91f043a81d1b48fbf803e68d` |
| tlv-codec | 0.2.3 | `sha256:e5e9b864741e2d262612049c230bac9b5395cd32b912ae1e29fb9ef33ecb8ee4` |
| Jhuster/TLV | None | `daf64b6629526ed6b571bfdd226381df6671294e` |
| uttlv | 0.7.1 | `40a7d1b5e1b264f36610e3c3e32f91042fe4dc80` |

The migration target used for the comparison is Corpus
`44a0a7e36f51ed8c184e5421658b55aca58b0a82`, the commit that Probe verified in
OpenTLV/opentlv-probe#104.

## Adapter runs

Every run requests `decode`, `strict`, `sequence` of
`urn:opentlv:corpus:standard:fixed:1` with the rule set `flat`. A full run
selects all 282 active checks. A smoke run selects four cases:
`fixed.flat.000004`, `000008`, `000012` and `000016`.

| Column in `checks.tsv` | Adapter | Evidence | Scope | Platform | Result |
| --- | --- | --- | --- | --- | --- |
| `opentlv_0_2_0_reader` | `opentlv-adapter` 0.1.0-dev | Release | Full | Linux x64 | 282 passed |
| `candidate_reader` | `opentlv-adapter` 0.1.0-dev | Candidate | Full | Linux x64 | 282 passed |
| `candidate_cursor` | `opentlv-format-cursor` 0.1.0-dev | Candidate | Full | Linux x64 | 282 passed |
| `tlv_rs_linux` | `tlv-rs-adapter` 0.1.0 | CI and retained report | Full | Linux x64 | 154 passed, 128 unsupported |
| `tlv_rs_windows` | `tlv-rs-adapter` 0.1.0 | CI and retained report | Full | Windows x64 | 154 passed, 128 unsupported |
| `go_tlv_smoke` | `go-tlv-adapter` 0.1.0 | CI log | Smoke | Linux x64 | 3 passed, 1 unsupported |
| `tlv_codec_smoke` | `tlv-codec-adapter` 0.1.0 | CI | Smoke | Linux and Windows x64 | 3 passed, 1 unsupported |

The values in `checks.tsv` mean:

| Value | Meaning |
| --- | --- |
| `pass` | Probe judged the check and it passed |
| `unsupported` | Probe selected the check, but the adapter does not declare the configuration |
| `eligible` | Outside the smoke scope. The adapter declares the configuration, but the baseline has no verdict |
| `excluded` | Outside the smoke scope. The adapter does not declare the configuration |

The go-tlv adapter declares 175 checks and the tlv-codec adapter 51. **Do not
read `eligible` as a pass.** [go-tlv](go-tlv.md#runtime-coverage) and
[tlv-codec](tlv-codec.md#compatibility-mismatch) document eligible inputs that
these libraries reject.

### Where the reports are

| Evidence | Location | SHA-256 of the report |
| --- | --- | --- |
| Release reader | `fixed-report.json` in `opentlv-testlab-0.2.0-fixed-e2e.tar.gz` of [release 0.2.0] | `8e9d04cde03f62bff54356c4804495c2879b6b1aca6fea6bf6f77b4afd19c190` |
| Candidate reader | [reader-report.json](evidence/fixed-candidate/reader-report.json) | `90d7faba34fd017c428be0a1e53150f302ea4fb5ac039a463e612c9f0f2c39c0` |
| Candidate cursor | [cursor-report.json](evidence/fixed-candidate/cursor-report.json) | `4b3261f61e611dc5b708cde97bfbc7e93e89f43b2164a5d80dbc30f8a67fd39a` |
| tlv-rs, Linux | [linux-x64.json](evidence/tlv-rs/linux-x64.json) | `4264417979be79f848ec584320eb5e69a3999ab94260d73a52fd9422af967654` |
| tlv-rs, Windows | [windows-x64.json](evidence/tlv-rs/windows-x64.json) | `35d42c5012ee893aa1b6b7076227ac601039ab7b4a1a786295333ff06f9ca97f` |
| tlv-codec, Linux | Artifact `tlv-codec-ubuntu-24.04-52290728948-1` of the [release run] | `a98e571eca81f19d156840a75acfed75f1cc3eed7a7de77f53628d2bb6ee9632` |
| tlv-codec, Windows | Artifact `tlv-codec-windows-2022-52290728948-1` of the [release run] | `7eb816a2acf52a0b61c23adac3da7e73a624bd94b9375e947236e6deae11f6d1` |

The artifacts of the release run expire on 2027-03-28. The go-tlv job
publishes no report, only its log. `checks.tsv` keeps the results of both.

## Direct observations

These experiments call a library without an adapter. They have no Probe
verdict, are not in `checks.tsv`, and never count as conformance evidence.

| Experiment | Platform | Inputs | Record |
| --- | --- | --- | --- |
| [Jhuster/TLV C](external-fixed-libraries.md#reproduce-the-jhustertlv-c-observations) | Linux x64 | `fixed.flat.000130` and one input with a repeated tag | [observations.txt](evidence/jhuster-c/observations.txt) |
| [Jhuster/TLV Java](https://github.com/OpenTLV/opentlv-testlab/blob/v0.2.0/docs/external-fixed-libraries.md#reproduce-the-jhustertlv-java-observations) | Linux x64 | The same two inputs | [observations.txt](https://github.com/OpenTLV/opentlv-testlab/blob/v0.2.0/docs/evidence/jhuster-java/observations.txt) |
| [uttlv](https://github.com/OpenTLV/opentlv-testlab/blob/v0.2.0/docs/uttlv.md#reproduce-the-observations) | Linux and Windows x64 | Cases 1, 2, 4 and 15 | [observations.json](https://github.com/OpenTLV/opentlv-testlab/blob/v0.2.0/docs/evidence/uttlv/observations.json) |

## Reproduce the baseline

Use a separate clean checkout of the tag, so that the old toolchain never mixes
with the migrated one:

```sh
git clone --branch v0.2.0 https://github.com/OpenTLV/opentlv-testlab.git testlab-0.2.0
```

In that checkout, follow the
[dependency setup](https://github.com/OpenTLV/opentlv-testlab/blob/v0.2.0/docs/dependencies.md#build-from-a-clean-checkout)
and then the commands for each run:

| Run | Commands at `v0.2.0` |
| --- | --- |
| Release reader | [Fixed TLV execution](https://github.com/OpenTLV/opentlv-testlab/blob/v0.2.0/docs/fixed-execution.md) |
| Candidate reader and cursor | [Candidate comparison](https://github.com/OpenTLV/opentlv-testlab/blob/v0.2.0/docs/fixed-execution.md#reproduce-the-candidate-comparison) |
| tlv-rs | [tlv-rs runs](https://github.com/OpenTLV/opentlv-testlab/blob/v0.2.0/docs/tlv-rs.md#reproduce-the-runs) |
| go-tlv | [go-tlv protocol checks](https://github.com/OpenTLV/opentlv-testlab/blob/v0.2.0/docs/go-tlv.md#reproduce-the-protocol-checks) |
| tlv-codec | [tlv-codec protocol checks](https://github.com/OpenTLV/opentlv-testlab/blob/v0.2.0/docs/tlv-codec.md#reproduce-the-protocol-checks) |

On 2026-12-29, local runs from a clean checkout of this commit gave the same
check records as the reports above. They used GCC 15.2.0, Rust 1.88.0 and
Python 3.14.4 on Linux (WSL), and Rust 1.88.0, Go 1.27.5 and Python 3.11 on
Windows. The three direct experiments also gave their recorded output. go-tlv,
uttlv and Jhuster/TLV Java ran only on Windows.

## Old and new checks

Check IDs did not change, so match old and new checks by ID.

| Group | Checks | Kind of change |
| --- | ---: | --- |
| Retained | 282 | Representation only: new digest, same configuration, input, request, clauses and expected result |
| Changed meaning | 0 | None |
| Removed | 0 | None |
| Added to `decode`, `strict`, `sequence` | 128 | Coverage |
| Added with the 13 other requests | 1,186 | Coverage |
| Total in the new snapshot | 1,596 | |

The Corpus records each digest transition as a reviewed `migration` event in
`lifecycle.json`. The [Corpus migration guide] lists the checks per request.

If an adapter keeps its declared configurations for the strict decode, expect
this selection in the new snapshot:

| Adapter | Baseline checks | Added checks | Total of 410 |
| --- | ---: | ---: | ---: |
| `opentlv-adapter`, `opentlv-format-cursor` | 282 | 128 | 410 |
| `tlv-rs-adapter` | 154 | 72 | 226 |
| `go-tlv-adapter` | 175 | 120 | 295 |
| `tlv-codec-adapter` | 51 | 50 | 101 |

The added checks have no baseline verdict. A failure among them is a new
observation, not a regression.

### Run the reconciliation

With one Corpus checkout at each revision, run this from the TestLab root. It
needs only Python 3.11 or newer:

```sh
python tests/evidence_baseline.py --baseline-corpus <corpus-0.2.0> --corpus <new-corpus>
```

The [check](../tests/evidence_baseline.py) recalculates every digest from the
case files and compares the definitions without their identity numbers. It
fails if a check was removed, changed its meaning, or has a digest without the
recorded review. Three options help with a review:

- `--list-added` prints the ID, request and digest of every added check.
- `--report <column> <path>` verifies an original baseline report against a
  column of `checks.tsv`. Equal check records are not enough: the adapter,
  library revision, platform, Corpus files and SHA-256 must be the ones in
  [`reports.json`](evidence/pre-migration/reports.json).
- `--rerun <column> <path>` verifies a new run of the baseline. It checks the
  same identity, but not the SHA-256 or the TestLab revision.

## Rules for the migration

- **Keep the evidence apart.** Release, candidate, smoke and direct evidence
  each keep their own record. One never replaces another.
- **Do not change old evidence.** The retained reports, release assets and tags
  stay as published. Migrated runs produce new reports.
- **Do not carry over exemptions.** The baseline has no known-defect
  declarations. A new digest never inherits one: review the new observation
  first, as [known defects](known-defects.md) requires.

[#95]: https://github.com/OpenTLV/opentlv-testlab/issues/95
[release 0.2.0]: https://github.com/OpenTLV/opentlv-testlab/releases/tag/v0.2.0
[release run]: https://github.com/OpenTLV/opentlv-testlab/actions/runs/52290728948
[Corpus migration guide]: https://github.com/OpenTLV/opentlv-corpus/blob/44a0a7e36f51ed8c184e5421658b55aca58b0a82/docs/migration-0.3.0.md#requests-and-expected-counts
