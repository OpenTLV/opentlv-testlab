<!--
SPDX-FileCopyrightText: 2026 Marek Cingel
SPDX-License-Identifier: MIT
-->

# OpenTLV TestLab

OpenTLV TestLab is the integration repository that connects concrete
TLV implementations to [OpenTLV Probe], the generic test runner for the
[OpenTLV Corpus]. TestLab supplies the native OpenTLV adapter, the dependency
pins, and the command for the Fixed TLV execution. Probe loads the Corpus,
runs the adapter, evaluates its observations, and writes the report.

## Status

TestLab builds a native JSON Lines adapter against the pinned OpenTLV
library with CMake and verifies the
[integration dependency pins](docs/dependencies.md) against the Probe and
Corpus checkouts, installed Probe contracts, and OpenTLV source archive.
The [local execution](docs/fixed-execution.md) passed all 410 strict sequence
decode checks of Fixed TLV. OpenTLV accepted 317 inputs and rejected 93 with
the expected truncation reasons. The
[hosted job](docs/ci.md#fixed-tlv-conformance) runs the same command and
retains its evidence. Keyed lookup is a separate
[result of its own request](docs/request-results.md). Two adapters declare the
strict lookup of the last occurrence: [Jhuster/TLV Java](docs/jhuster-tlv.md)
passed the 12 checks that have its configuration, and
[Python uttlv](docs/uttlv.md) declares 66 checks and runs a smoke scope.
[Jhuster/TLV C](docs/jhuster-tlv.md#results-of-the-c-port) supports only the lookup
of the first occurrence where the Corpus guarantees valid input, and passed the 6
checks that have its configuration. The
[development readiness](docs/governance.md#development-readiness) record
lists the bootstrap evidence, the deferred release work, and the known
limitations.

The [Fixed candidate comparison](docs/fixed-execution.md#fixed-candidate-comparison)
records separate Probe reports for the generic cursor and the public reader.
Both passed all 410 checks locally on the same candidate revision. The
retained reports cover the 282 checks of the previous Corpus pin.

The [pre-migration baseline](docs/pre-migration-baseline.md) records the pins,
scope and results of every adapter run at TestLab 0.2.0. It maps all 282
checks to the release-scoped Corpus. The
[migration guide](docs/migration-0.3.0.md) explains the breaking change, how
to move or stay on 0.2.0, and what was verified.

TestLab selected Jhuster/TLV first to exercise how it records library limits.
The [repeatable C experiment](docs/external-fixed-libraries.md#reproduce-the-jhustertlv-c-observations)
shows that the C API loses repeated tags, so strict sequence decode is unsupported.
The [Java port](docs/jhuster-tlv.md) runs through Probe for keyed lookup, and
returns the last value of a repeated tag. The C port keeps the first, and has no
result for a rejected input, so strict lookup is unsupported as well.
The [Rust tlv-rs adapter](docs/tlv-rs.md) passed 226 strict-sequence checks
through Probe on Linux and Windows x64. Probe excluded 184 checks by length
width. The [Go adapter](docs/go-tlv.md) declares 295 checks in the
pinned selection, including 126 checks outside the Rust selection.
The [Rust tlv-codec adapter](docs/tlv-codec.md) declares 101 checks,
40 of them outside the tlv-rs selection, and runs a four-case public smoke
scope. Its sequence iterator rejects empty values.
The [Python uttlv adapter](docs/uttlv.md) supports only keyed lookup. Repeated
tags share a single key, so strict sequence decode is unsupported.
See the [selection decision](docs/external-fixed-libraries.md#decision).

The release baseline approved in [#21] uses OpenTLV for [Fixed TLV]. The
execution uses the release-scoped Corpus snapshot and the CLI, protocol and
report contracts of the Probe revision that reads it.

## Responsibilities

| Component | Owns | Does not own |
| --- | --- | --- |
| TestLab | Concrete library adapters; pins of Probe, the Corpus, and each implementation; test execution configurations; hosted integration jobs and their evidence; [finding triage and disclosure](docs/triage.md); the [findings registry](docs/findings-registry.md) and its [Bugs and Findings report](docs/bugs-and-findings.md); [reproduction and upstream report templates](docs/reporting.md); [known-defect declarations](docs/known-defects.md) | Case data, expectations, the case contract, Corpus loading and selection, evaluation, verdicts, the report schema |
| [OpenTLV Probe] | Offline loading and validation of a pinned Corpus snapshot; lifecycle selection; digest verification; the versioned JSON Lines adapter protocol; bounded adapter execution; generic evaluation; the versioned report schema; the exit code | Case data, expectations, domain-specific logic, concrete library adapters |
| [OpenTLV Corpus] | Reviewed test cases, normative domain contracts, the case contract and schemas, identities, lifecycle, and the definition digest | Execution, protocols, comparison code, reports, adapters |

## First Fixed TLV execution

### Native adapter

The adapter for the OpenTLV library is written in C++17. It builds
with CMake against the pinned OpenTLV release archive and uses no
third-party library. [#25] selected this
[language and build method](docs/dependencies.md#native-language-and-build-method).

- **Protocol.** The adapter implements Probe's version 2 JSON Lines
  specification. It flushes each record to standard output and writes
  execution diagnostics to standard error. The pinned OpenTLV reader
  returns diagnostics through its API and writes nothing to either stream.
- **Operation.** The adapter performs the strict, flat sequence decode
  of Fixed TLV through public OpenTLV APIs only. It supports tag
  and length widths of 1 through 8 octets with independent byte orders,
  including either byte-order spelling of a 1-octet field, empty input,
  repeated tags, lossless hexadecimal tags and values, and validation of the
  complete input.
- **Handshake.** The adapter identifies both builds, declares all Fixed
  configurations and lists the native input-buffer size limit of this
  target. The declaration covers only the strict sequence decode, and
  Fixed TLV has an empty capability list.
- **Responses.** The adapter returns canonical observations, never
  verdicts. It returns no partial accepted result for a rejected input, and
  it keeps implementation limits and execution faults distinct from format
  rejection. An optional `native_code` is diagnostic only.
- **No test switches.** The adapter has no fault-injection modes or
  test-only switches. Runner failures, such as malformed responses, crashes,
  and timeouts, are tested with Probe's own stub adapters.

### Pinned dependencies

[`pins.json`](pins.json) pins each dependency at a reviewed version or
revision. [Integration dependencies](docs/dependencies.md) documents the
pins, the clean-checkout build, and the compatibility check, and defines how
the adapter records its own revision.

- **Probe.** Commit `45acf36`, with the command-line interface, protocol
  version 2 with its specification, message schemas, and example
  transcripts, report schema 5, and known-defect declaration contract 2,
  all from that revision. Mixing contract revisions could invalidate an
  otherwise correct integration, so the compatibility check verifies the
  digest and identity of every contract file and reports any unexpected
  one.
- **Corpus.** Commit `44a0a7e`, the first release-scoped layout that Probe
  verified. It covers all 256 tag and length configuration spellings.
- **OpenTLV library.** Release 0.2.0, as its source archive with a pinned
  SHA-256 digest.

### Test execution

The [execution record](docs/fixed-execution.md) gives the direct Probe
command, the revisions tested, and the steps to verify the report.
The command returns Probe's exit code.

| Exit code | Meaning |
| --- | --- |
| 0 | Successful, judged execution |
| 1 | Failed execution or insufficient evidence, including zero judged checks |
| 2 | Command-line misuse |
| 3 | Unresolved conformance mismatch |

The run passes TestLab's [known-defect declarations](docs/known-defects.md)
to Probe. A failed check that a reviewed declaration matches exactly keeps
its `fail` verdict but is `known`, and does not cause exit code 3. A stale
required declaration is a failure, exit code 1. Every other conformance
mismatch is unresolved. There are no declarations yet.

### Hosted integration and evidence

The [`fixed-e2e` workflow](.github/workflows/fixed-e2e.yml) implements the
hosted check for [#23]. Its [CI documentation](docs/ci.md#fixed-tlv-conformance)
describes the artifact contents and merge policy.

- **Outcome.** Any nonzero Probe exit code fails the job. Failures are not
  masked, and existing required checks are not weakened.
- **Evidence.** The job keeps the unmodified JSON report and its
  provenance, also when it fails, where they are available.
- **Report checks.** The report is validated against the pinned report
  schema. The job checks identities, definition digests, observations,
  coverage, and reproduction information, without recalculating verdicts.
- **Support.** The job checks the reported support and the count of
  unsupported checks, which may be zero. A genuine unsupported
  configuration or implementation limit must be visible and must not count
  as a pass. No configuration is fabricated, no support is reduced, and no
  expectation is altered to exercise this path.
- **Findings workflow.** The
  [`findings-workflow` check](docs/findings-workflow.md) takes a synthetic
  finding of a fictional implementation through triage, the registry, the
  minimal reproduction, the report, and the known-defect declarations, with
  the pinned Probe and its stub adapter on pinned Corpus checks. Its hosted
  evidence shows a new, a tolerated, a changed, and a fixed finding.
- **Merge gating.** Both jobs are visible checks that are not required for
  merge. Triage is ready, and the
  [reassessment](docs/ci.md#merge-gating) recommends requiring them; the
  maintainer decides and changes the ruleset. The outcome of each job and
  whether its check is required are documented separately.

### Not in the first test execution

- **Benchmarking.** Benchmarking is not part of the first test execution
  and has no approved design.
- **Further scope.** Additional libraries and bindings, differential
  testing, other formats, encoding, round trips, structural decoding,
  fuzzing, and OpenTLV Workspace changes are deferred.

## Repository layout

| Path | Contents |
| --- | --- |
| `.github/` | GitHub Actions workflows and the Dependabot configuration |
| `adapters/<language>/<library>/` | Probe [adapters](docs/development.md#add-an-adapter), each with its sources, build configuration, manifests, and supporting scripts |
| `CMakeLists.txt` | Entry point of the native build |
| `cmake/` | Compatibility checks for integration pins |
| `docs/` | Contributor documentation and the governance record |
| `libs/` | Libraries shared by adapters: the strict JSON reader and writer, and the [build and session support](docs/dependencies.md#native-opentlv-adapters) of the native OpenTLV adapters |
| `LICENSES/` | License texts referenced by the SPDX metadata |
| `schemas/` | JSON Schema of the [findings registry](docs/findings-registry.md) records |
| `scripts/` | Schema and consistency check of the findings registry, the renderer of its report, the check of the known-defect declarations, the [results of each request](docs/request-results.md), and the release asset tool |
| `tests/` | Adapter checks against the pinned Probe wire contracts, a C99 check of the native support, checks of old and mixed dependencies, tests of the findings registry check, its report, and the known-defect declaration check with synthetic records, the evidence check of the Fixed TLV runs with their required checks, tests of the results of each request, checks of the synthetic report examples, the end-to-end verification of the findings workflow, and tests of the release asset tool |

The root holds the repository metadata and configuration. It includes
`.editorconfig` and `.gitattributes`, which define the
[file conventions](docs/development.md#file-conventions), and the
configuration and hash-locked tool pins of the
[local quality checks](docs/development.md#run-the-local-checks).
`requirements-actions.txt` pins the
[workflow analyzer](docs/ci.md#workflow-analyzers) of the hosted checks.
`pins.json` pins the [integration dependencies](docs/dependencies.md).
`known-defects.json` holds the [known-defect declarations](docs/known-defects.md)
of the Fixed TLV run.
`build/` is an ignored local scratch and build directory.

## Development

The [development guide](docs/development.md) describes how to set up a clean
checkout, install the pinned contributor tools, run the local quality
checks, and prepare a pull request.
[Integration dependencies](docs/dependencies.md) describes the pinned
dependencies and how to build from a clean checkout.
[Continuous integration](docs/ci.md)
describes the hosted checks that run on every pull request and push to
`main`, and Full CI for a release candidate.
[Releasing](docs/releasing.md) describes the release contents, the Release
workflow, its settings, and how to verify a release.

## Contributing

For a bug, proposal, or maintenance task, start with the
[issue chooser](https://github.com/OpenTLV/opentlv-testlab/issues/new/choose).
Follow the shared [contribution guidelines] for branch names, commit messages,
pull requests, labels, and changelog entries. The [code of conduct] applies
to project discussions and reviews.

For usage questions, consult the [support guide].
Report a suspected vulnerability privately through the [security policy].
[Finding triage and responsible disclosure](docs/triage.md) describes how
maintainers handle what a TestLab execution observes, in OpenTLV and in
external implementations. The [findings registry](docs/findings-registry.md)
records the disclosed, non-security findings, the
[Bugs and Findings report](docs/bugs-and-findings.md) lists them, and
[reproduction and upstream reporting](docs/reporting.md) gives the templates
that maintainers use to report them to their owners. The
[findings workflow verification](docs/findings-workflow.md) checks the whole
workflow with synthetic evidence.

Changes reach `main` through pull requests with signed commits, as defined
by the organization [governance baseline]. The
[repository governance record](docs/governance.md) lists the settings that
maintainers have verified. Notable changes are listed in the
[changelog](CHANGELOG.md).

## License

OpenTLV TestLab is distributed under the [MIT License](LICENSE). Each file
carries SPDX copyright and license metadata, as described in
[licensing metadata](docs/licensing.md).

[#21]: https://github.com/OpenTLV/opentlv-testlab/issues/21
[#23]: https://github.com/OpenTLV/opentlv-testlab/issues/23
[#25]: https://github.com/OpenTLV/opentlv-testlab/issues/25
[OpenTLV Probe]: https://github.com/OpenTLV/opentlv-probe
[OpenTLV Corpus]: https://github.com/OpenTLV/opentlv-corpus
[Fixed TLV]: https://github.com/OpenTLV/opentlv-corpus/blob/main/fixed/README.md
[contribution guidelines]: https://github.com/OpenTLV/.github/blob/main/CONTRIBUTING.md
[code of conduct]: https://github.com/OpenTLV/.github/blob/main/CODE_OF_CONDUCT.md
[support guide]: https://github.com/OpenTLV/.github/blob/main/SUPPORT.md
[security policy]: https://github.com/OpenTLV/opentlv-testlab/security/policy
[governance baseline]: https://github.com/OpenTLV/.github/blob/main/docs/governance.md
