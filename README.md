<!--
SPDX-FileCopyrightText: 2026 Marek Cingel
SPDX-License-Identifier: MIT
-->

# OpenTLV TestLab

OpenTLV TestLab will be the integration repository that connects concrete
TLV implementations to [OpenTLV Probe], the generic test runner for the
[OpenTLV Corpus]. TestLab will hold the adapters for those implementations,
the pinned versions of Probe, the Corpus, and each implementation, the test
execution configurations, the hosted integration jobs, and the evidence they
produce. TestLab will not be a second runner. Probe loads the Corpus, runs
the adapters, evaluates their observations, and writes the report; TestLab
will contain no runner, Corpus loader, or evaluator of its own.

## Status

TestLab is not implemented yet. The repository contains documentation,
licensing metadata, the governance record, and the local and hosted quality
checks. It contains no adapter, build configuration, dependency pin, test
execution configuration, or integration job. The
[development readiness](docs/governance.md#development-readiness) record
lists the bootstrap evidence, the deferred release work, and the known
limitations.

The design below was approved in [#21]. Everything in it is planned, not
implemented. Its first goal is one real test execution: [Fixed TLV edition 1]
conformance cases run through the Probe command-line interface against the
OpenTLV library as the only implementation. The child issues of [#21] track
each part. The execution needs a reviewed snapshot of active Fixed cases
from [Corpus #29] and the minimal Probe command-line interface, with its
published protocol and report contracts, from [Probe #16].

## Responsibilities

| Component | Owns | Does not own |
| --- | --- | --- |
| TestLab | Concrete library adapters; pins of Probe, the Corpus, and each implementation; test execution configurations; hosted integration jobs and their evidence; later, known-defect declarations | Case data, expectations, the case contract, Corpus loading and selection, evaluation, verdicts, the report schema |
| [OpenTLV Probe] | Offline loading and validation of a pinned Corpus snapshot; lifecycle selection; digest verification; the versioned JSON Lines adapter protocol; bounded adapter execution; generic evaluation; the versioned report schema; the exit code | Case data, expectations, domain-specific logic, concrete library adapters |
| [OpenTLV Corpus] | Reviewed test cases, normative domain contracts, the case contract and schemas, identities, lifecycle, and the definition digest | Execution, protocols, comparison code, reports, adapters |

## Planned first test execution

### Native adapter

[#24] implements the adapter for the OpenTLV library, and [#25] selects and
documents its native language and build method.

- **Protocol.** The adapter will implement the versioned JSON Lines
  protocol from Probe's published specification, message schemas, and
  example transcripts, not from Probe's Python implementation. Probe starts
  it as a separate process. Standard output carries only protocol records;
  library logging is redirected away from it, and Probe captures bounded
  diagnostics from standard error.
- **Operation.** The adapter will perform the strict, flat sequence decode
  of Fixed TLV edition 1 through public OpenTLV APIs only. It supports tag
  and length widths of 1 through 8 octets with independent byte orders,
  including either byte-order spelling of a 1-octet field, empty input,
  repeated tags, lossless hexadecimal tags and values, and validation of the
  complete input.
- **Handshake.** The adapter declares its own and the implementation's
  identity and versions, the configurations and requests it supports, and
  its known implementation limits. It distinguishes "no known limits" from
  missing information, and it declares no Corpus capability that Fixed
  edition 1 does not define.
- **Responses.** The adapter returns canonical observations, never
  verdicts. It returns no partial accepted result for a rejected input, and
  it keeps implementation limits and execution faults distinct from format
  rejection. An optional `native_code` is diagnostic only.
- **No test switches.** The adapter has no fault-injection modes or
  test-only switches. Runner failures, such as malformed responses, crashes,
  and timeouts, are tested with Probe's own stub adapters.

### Pinned dependencies

[#25] pins each dependency at a reviewed version or revision and records it
together with the adapter revision:

- **Probe.** The command-line interface, the JSON Lines specification, the
  message schemas, the example transcripts, and the report schema, all from
  the same Probe revision. Mixing contract revisions could invalidate an
  otherwise correct integration, so their compatibility is checked and an
  unexpected schema identity is reported.
- **Corpus.** The reviewed revision or release that contains the initial
  Fixed edition 1 cases.
- **OpenTLV library.** The version or revision that the adapter builds
  against.

### Test execution

[#26] configures the test execution. From a clean checkout, a contributor
builds the adapter and runs the pinned Probe command-line interface on the
normative Fixed cases, with Probe's default selection of active cases. The
exact command and the pins are recorded, so the execution can be
reproduced.

The first successful execution must judge at least one check with the real
library. It covers the initial accepted and rejected cases, including empty
input, repeated tags, byte-order variants, and truncation. TestLab keeps the
Probe exit code unchanged:

| Exit code | Meaning |
| --- | --- |
| 0 | Successful, judged execution |
| 1 | Failed execution or insufficient evidence, including zero judged checks |
| 2 | Command-line misuse |
| 3 | Unresolved conformance mismatch |

Until known-defect declarations exist, every conformance mismatch is
unresolved.

### Hosted integration and evidence

[#23] verifies the integration in a hosted end-to-end job.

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
- **Merge gating.** The proposed rollout starts the job as a visible check
  that is not required for merge, until triage is ready and maintainers
  approve. The job outcome and whether the check is required are documented
  separately.

### Not in the first test execution

- **Benchmarking.** Benchmarking is not part of the first test execution
  and has no approved design.
- **Known defects.** A later phase adds exact known-defect declarations,
  with upstream references, disclosure, and investigation, which TestLab
  will own. Probe will apply them to the CI result without changing
  conformance results.
- **Further scope.** Additional libraries and bindings, differential
  testing, other formats, encoding, round trips, structural decoding,
  fuzzing, releases, and OpenTLV Workspace changes are deferred.

## Repository layout

| Path | Contents |
| --- | --- |
| `.github/` | GitHub Actions workflows and the Dependabot configuration |
| `docs/` | Contributor documentation and the governance record |
| `LICENSES/` | License texts referenced by the SPDX metadata |

The root holds the repository metadata and configuration. It includes
`.editorconfig` and `.gitattributes`, which define the
[file conventions](docs/development.md#file-conventions), and the
configuration and hash-locked tool pins of the
[local quality checks](docs/development.md#run-the-local-checks).
`requirements-actions.txt` pins the
[workflow analyzer](docs/ci.md#workflow-analyzers) of the hosted checks.
`build/`
is an ignored local scratch directory. No source, test, or build
directories exist yet. They are added together with the native adapter.

## Development

The [development guide](docs/development.md) describes how to set up a clean
checkout, install the pinned contributor tools, run the local quality
checks, and prepare a pull request. [Continuous integration](docs/ci.md)
describes the hosted checks that run on every pull request and push to
`main`.

## Contributing

For a bug, proposal, or maintenance task, start with the
[issue chooser](https://github.com/OpenTLV/opentlv-testlab/issues/new/choose).
Follow the shared [contribution guidelines] for branch names, commit messages,
pull requests, labels, and changelog entries. The [code of conduct] applies
to project discussions and reviews.

For usage questions, consult the [support guide].
Report a suspected vulnerability privately through the [security policy].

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
[#24]: https://github.com/OpenTLV/opentlv-testlab/issues/24
[#25]: https://github.com/OpenTLV/opentlv-testlab/issues/25
[#26]: https://github.com/OpenTLV/opentlv-testlab/issues/26
[Corpus #29]: https://github.com/OpenTLV/opentlv-corpus/issues/29
[Probe #16]: https://github.com/OpenTLV/opentlv-probe/issues/16
[OpenTLV Probe]: https://github.com/OpenTLV/opentlv-probe
[OpenTLV Corpus]: https://github.com/OpenTLV/opentlv-corpus
[Fixed TLV edition 1]: https://github.com/OpenTLV/opentlv-corpus/blob/main/fixed/README.md
[contribution guidelines]: https://github.com/OpenTLV/.github/blob/main/CONTRIBUTING.md
[code of conduct]: https://github.com/OpenTLV/.github/blob/main/CODE_OF_CONDUCT.md
[support guide]: https://github.com/OpenTLV/.github/blob/main/SUPPORT.md
[security policy]: https://github.com/OpenTLV/opentlv-testlab/security/policy
[governance baseline]: https://github.com/OpenTLV/.github/blob/main/docs/governance.md
