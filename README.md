<!--
SPDX-FileCopyrightText: 2026 Marek Cingel
SPDX-License-Identifier: MIT
-->

# OpenTLV TestLab

OpenTLV TestLab will provide tools for testing, benchmarking, and validating
the interoperability of TLV libraries and implementations.

The repository bootstrap is complete, but the repository does not contain
any tools, tests, or benchmarks yet. It currently holds the documentation,
licensing metadata, governance record, and local and hosted quality checks
that contributors need before any implementation is added. The
[development readiness](docs/governance.md#development-readiness) record
lists the evidence, the deferred release work, and the known limitations.

## Scope and status

The runtime architecture has not been designed. The following decisions are
deferred to dedicated design work, and nothing in this repository depends
on them yet:

- Which TLV libraries and implementations TestLab exercises.
- How an implementation is connected to TestLab, including any adapter
  protocol.
- The runner that executes tests and benchmarks, and the format of its
  results.
- The implementation language, the build system, and the test and benchmark
  frameworks.

Until those decisions are approved, changes to this repository do not add
runtime code, adapters, benchmark fixtures, or language-specific build
infrastructure.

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
directories exist yet. They are added together with the first
implementation.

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

[contribution guidelines]: https://github.com/OpenTLV/.github/blob/main/CONTRIBUTING.md
[code of conduct]: https://github.com/OpenTLV/.github/blob/main/CODE_OF_CONDUCT.md
[support guide]: https://github.com/OpenTLV/.github/blob/main/SUPPORT.md
[security policy]: https://github.com/OpenTLV/opentlv-testlab/security/policy
[governance baseline]: https://github.com/OpenTLV/.github/blob/main/docs/governance.md
