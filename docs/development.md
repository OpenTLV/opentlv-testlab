<!--
SPDX-FileCopyrightText: 2026 Marek Cingel
SPDX-License-Identifier: MIT
-->

# Developing OpenTLV TestLab

This guide takes a contributor from a clean checkout to passing local
checks and a ready pull request. It applies only to OpenTLV/opentlv-testlab.
The shared [contribution guidelines] define branch names, commit messages,
pull requests, labels, and changelog entries for every OpenTLV repository.

The [integration dependencies guide](dependencies.md) describes how to
build the pinned OpenTLV library with CMake, check the Probe and Corpus
revisions, and install the Probe CLI in a dedicated Python environment.
The Python environment below runs the contributor tools.

## Prerequisites

- [Git](https://git-scm.com/), with commit signing configured as described
  in the [contribution guidelines].
- CPython 3.11, 3.12, 3.13, or 3.14 with `pip` and `venv`. CPython 3.11 is
  the oldest release that every pinned tool supports. CPython 3.15 is not
  supported yet: `pyjson5` 2.0.1, a dependency of PyMarkdown, publishes no
  wheels for it, so the lock does not install.
- Network access to GitHub to clone, and to PyPI to install the pinned
  contributor tools. The checks themselves run offline.

On Windows, the `python` command can be an alias that opens the Microsoft
Store. Use the `py` launcher described in [Using Python on Windows] if
`python --version` does not print a version; for example, `py -3.11 -m venv
.venv` creates the environment below. On Debian and Ubuntu, install the
`python3-venv` package, or the package for the specific version, such as
`python3.11-venv`.

## Set up a clean checkout

Clone the repository and check the interpreter:

```sh
git clone https://github.com/OpenTLV/opentlv-testlab.git
cd opentlv-testlab
python --version
```

Create a virtual environment in `.venv/`, which Git ignores, and activate
it:

| Shell | Commands |
| --- | --- |
| Linux and macOS | `python -m venv .venv` then `. .venv/bin/activate` |
| Windows PowerShell | `python -m venv .venv` then `.venv\Scripts\Activate.ps1` |
| Windows Command Prompt | `python -m venv .venv` then `.venv\Scripts\activate.bat` |
| Git Bash on Windows | `python -m venv .venv` then `. .venv/Scripts/activate` |

If PowerShell refuses to run the activation script, allow local scripts for
the current session with
`Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned`. See
[about Execution Policies].

With the environment active, install the hash-locked tools, verify their
dependencies, and install the Git hook:

```sh
python -m pip install --require-hashes --only-binary=:all: -r requirements-dev.txt
python -m pip check
pre-commit install
```

The install puts every tool in `.venv/`. `pre-commit install` adds a hook
to `.git/hooks/` that runs the checks on the files staged in every commit.
The hook runs the tools from the active environment, so activate it before
committing, including from an editor. pre-commit keeps a small state
database in its cache directory, `~/.cache/pre-commit` by default or the
directory that `PRE_COMMIT_HOME` names. Every hook is local, so pre-commit
downloads nothing.

## Run the local checks

Run every check on the whole repository:

```sh
pre-commit run --all-files
```

A clean checkout passes every check. Hooks for file types that the
repository does not contain, such as symbolic links, report
`(no files to check)`.

- pre-commit selects files that Git tracks. Stage new files with `git add`
  before a full run so that they are checked. The `reuse` check is the
  exception and also checks untracked files that Git does not ignore.
- A hook that fixes a file, such as JSON formatting or a missing final
  newline, fails the run. Review the change, stage it, and run the checks
  again.
- To run one check, pass its hook ID, for example
  `pre-commit run yamllint --all-files`.
- The commit hook checks only the staged files, except `reuse`, which
  checks the whole repository in a few seconds.

Before opening a pull request, also run these commands from the repository
root in a POSIX shell, such as Git Bash on Windows:

```sh
# Whitespace errors that the branch introduces
git diff --check origin/main
# Tracked files that an ignore rule matches
git ls-files --cached --ignored --exclude-standard
```

Both commands print nothing when the branch follows the conventions. When
you change a workflow, also run the
[workflow analyzers](ci.md#running-the-analyzers-locally). The `Quality`
and `Workflow analyzers` workflows run the same checks on every pull
request; see [continuous integration](ci.md). Record the checks you ran
locally and their results in the pull request, separately from the hosted
results.

### Checks

| Hook | Files | Behavior on failure |
| --- | --- | --- |
| `check-added-large-files` | All | Rejects files larger than 1 MiB |
| `check-case-conflict` | All | Rejects paths that differ only in case |
| `check-merge-conflict` | Text | Rejects conflict marker lines, such as a line of seven `=` signs |
| `check-symlinks` | Symbolic links | Rejects links whose target does not exist |
| `detect-private-key` | Text | Rejects files that contain a private key |
| `check-executables-have-shebangs` | Executable text | Rejects executable files without a `#!` line |
| `check-shebang-scripts-are-executable` | Text | Rejects files with a `#!` line that are not executable |
| `fix-byte-order-marker` | Text | Removes a UTF-8 byte order mark |
| `trailing-whitespace` | Text | Removes trailing whitespace |
| `end-of-file-fixer` | Text | Ends the file with exactly one newline |
| `mixed-line-ending` | Text | Rejects files that mix line ending styles |
| `check-json` | `*.json`, `.pymarkdown` | Rejects invalid JSON and objects with duplicate keys |
| `pretty-format-json` | `*.json`, `.pymarkdown` | Rewrites the file with two-space indentation, keeping the key order and non-ASCII characters |
| `check-toml` | TOML | Rejects invalid TOML |
| `yamllint` | YAML | Rejects syntax errors and style warnings |
| `findings` | Whole registry | Rejects [findings registry](findings-registry.md#checks) records that violate the schema or the registry rules |
| `findings-tests` | Tests | Runs the tests of the findings registry check with synthetic records |
| `findings-report` | Whole registry | Rejects a [Bugs and Findings report](findings-registry.md#report-checks) that differs from the registry records |
| `findings-report-tests` | Tests | Runs the tests of the Bugs and Findings report with synthetic records |
| `known-defects` | Declarations and registry | Rejects [known-defect declarations](known-defects.md#testlab-rules) that do not copy a reviewed registry record and the pins exactly |
| `known-defects-tests` | Tests | Runs the tests of the known-defect declaration check with synthetic records |
| `reporting-tests` | Tests | Checks the synthetic examples of the [report templates](reporting.md#checks) against their templates and registry records |
| `request-results-tests` | Tests | Runs the tests of the [results of each request](request-results.md) with synthetic sessions |
| `release-assets-tests` | Tests | Runs the tests of the [release asset tool](releasing.md#release-assets) with a synthetic repository and synthetic evidence |
| `evidence-baseline-tests` | Tests | Checks the retained reports against the [baseline](pre-migration-baseline.md#run-the-reconciliation), and that swapped or changed reports are rejected |
| `pymarkdown` | Markdown | Rejects Markdown style violations |
| `reuse` | Whole repository | Rejects files without copyright or license information, invalid license identifiers, and missing or unused license texts. See [licensing metadata](licensing.md) |

### Configuration choices

- The hooks cover the file types that the repository contains or that its
  configuration uses: Markdown, YAML, JSON, and TOML. Checks for a
  programming language are added with the first implementation.
- Markdown line length (`MD013`) is disabled. Changelog entries are single
  physical lines, and tables contain long links.
- Duplicate headings (`MD024`) are checked within each parent section.
  Changelog versions can use the same Keep a Changelog category headings.
- YAML files do not need a `---` document start marker, lines may have up to
  120 characters, and `on` is allowed as a mapping key for GitHub Actions
  workflows.
- REUSE is installed with its `charset-normalizer` extra. Without the
  system libmagic library, REUSE falls back to `charset-normalizer` for
  encoding detection, so the check needs no system packages on any
  platform.
- No spelling checker is configured. The documentation is small and uses
  many protocol and tool names, so a checker would need a reviewed word list
  to be useful. Add one with such a list when the documentation grows enough
  to need it.

## File conventions

`.editorconfig` and `.gitattributes` define the format of every text file:

- UTF-8 without a byte order mark, LF line endings, and a final newline.
- No trailing whitespace, and two-space indentation.
- Git stores text files with LF and checks them out with LF on every
  platform, whatever the local `core.autocrlf` setting. Files that Git
  detects as binary are stored unchanged.

An editor with [EditorConfig](https://editorconfig.org/) support applies
these settings. Markdown hard line breaks written as two trailing spaces are
whitespace errors; end the paragraph instead.

Executable files must start with a `#!` line, and files with a `#!` line
must be executable. Git records the executable bit, but Windows file systems
do not, so set it in the index:

```sh
git update-index --chmod=+x <path>
```

The repository has no executable files yet.

`.gitignore` excludes the local virtual environment, `.env` files, tool
caches, and `build/`. Add an ignore entry only for output that a tool of
this repository generates, and never to hide a file that belongs in the
repository. Personal editor and operating system files belong in a global
excludes file (`core.excludesFile`).

After changing `.gitattributes`, run `git add --renormalize .` and confirm
with `git status` that it stages no unexpected changes. A checkout made
before the change can still have working files with CRLF, which
`git ls-files --eol` reports as `w/crlf`. When `git diff -- <path>` shows no
local changes for such a file, delete it and restore it from the index:

```sh
rm <path>
git restore <path>
```

### Repository layout

The repository root holds only repository-wide metadata and configuration,
including the contributor tool configuration and pins. Documentation belongs
in `docs/` and license texts in `LICENSES/`. `build/` is the local scratch
directory, for example `build/issue_6/` for the build output, test logs, and
scratch files of a task. Git ignores it, so it can be removed at any time,
unless it holds the evidence of a private finding. Then complete the
[cleanup prerequisites](triage.md#retention-and-cleanup) first.

Add a new top-level directory together with the first maintained file that
needs it, and list it in the
[README layout table](../README.md#repository-layout). Do not add empty
placeholder directories or `.gitkeep` files for planned work.

### Add an adapter

Put each Probe adapter in `adapters/<language>/<library>/`:

| Adapter | Directory | Build |
| --- | --- | --- |
| OpenTLV | `adapters/cpp/opentlv/` | [CMake](dependencies.md#build-from-a-clean-checkout), from the repository root |
| Jhuster/TLV Java | `adapters/java/jhuster-tlv/` | [JDK](jhuster-tlv.md#reproduce-the-java-run), at the start of each session |
| Jhuster/TLV C | `adapters/c/jhuster-tlv/` | [GCC](jhuster-tlv.md#reproduce-the-c-run), at the start of each session |
| uttlv | `adapters/python/uttlv/` | None. It [imports the pinned wheel](uttlv.md#reproduce-the-runs) |
| go-tlv | `adapters/go/go-tlv/` | [Go](go-tlv.md#reproduce-the-protocol-checks) |
| tlv-codec | `adapters/rust/tlv-codec/` | [Cargo](tlv-codec.md#reproduce-the-protocol-checks) |
| tlv-rs | `adapters/rust/tlv-rs/` | [Cargo](tlv-rs.md#reproduce-the-runs) |

- Choose the language of the adapter's native implementation. For example,
  the Python protocol wrappers of go-tlv and Jhuster/TLV stay with their
  observers in `adapters/go/go-tlv/`, `adapters/java/jhuster-tlv/` and
  `adapters/c/jhuster-tlv/`. Create a language directory only with its first adapter.
- Build a further OpenTLV executable with the shared
  [native support](dependencies.md#native-opentlv-adapters) in
  `libs/opentlv-support/`. Put only code that several adapters share in `libs/`.
- Keep the sources, build configuration, manifests, lockfiles, supporting
  scripts, and format-specific code of the adapter in its directory. Write
  build output to `build/`. List generated lockfiles in `REUSE.toml`.
- Keep shared files at their existing locations: tests in `tests/`,
  dependency pins in `pins.json`, and known-defect declarations in
  `known-defects.json`. Experiments that call a library's API directly,
  without the Probe protocol, are not adapters and stay in `tests/`.
- [Declare support](#declare-support) for each request separately.
- Add each entry point as its own run to the
  [evidence check](fixed-execution.md#evidence-of-each-run), and record its
  required checks.
- Document how to build and run the adapter in `docs/`, add its checks to
  the [Fixed workflow](ci.md#fixed-tlv-conformance), and add it to the table
  above.

### Declare support

Each entry of `standards` in the handshake covers one format, one rule set and
one complete request: `operation`, `strictness` and `view`. Its
`configurations` schema applies only to that request.

- Add an entry only for a request that the library performs through its API.
  Reading never implies writing, and `strict` never implies `valid-input`.
- Give each request its own `configurations` schema, even when two are equal
  today.
- Answer any other request with `unsupported` and the cause `request`.

The adapter tests check this with the
[shared contract checks](../tests/release_contract.py). They send a real
request of the Corpus for each undeclared descriptor and apply Probe's support
decision to all 1,596 checks. `tests/test_support.py` covers a handshake that
decodes more widths than it encodes.

## Pinned tools

`requirements-dev.in` lists the direct contributor tools with exact versions.
`requirements-dev.txt` is generated from it and pins every direct and
transitive package to an exact version with SHA-256 hashes of its released
wheels. Do not edit `requirements-dev.txt` by hand.

| Tool | Version | Checks |
| --- | --- | --- |
| [jsonschema] | 4.26.0 | Validates [findings registry](findings-registry.md) records against their JSON Schema |
| [pre-commit] | 4.7.0 | Runs the hooks in `.pre-commit-config.yaml` |
| [pre-commit-hooks] | 6.0.0 | File size, path case conflicts, merge conflict markers, broken symbolic links, private keys, executable files and shebangs, byte order marks, whitespace, final newlines, line endings, JSON syntax and formatting, and TOML syntax |
| [yamllint] | 1.38.0 | YAML syntax and style, configured in `.yamllint.yaml` |
| [pymarkdownlnt] | 0.9.43 | Markdown style, configured in `.pymarkdown` |
| [REUSE] | 6.3.0 | SPDX copyright and license metadata, configured in file headers and `REUSE.toml` |

The `workflow-analyzers` CI job installs zizmor from the separate
`requirements-actions.txt`, which is not part of this lock. See
[updating the analyzers](ci.md#updating-the-analyzers).

The lock contains only wheels and has no platform-specific entries. It
records the hashes of every published wheel, so a platform is supported when
each locked package has a compatible wheel for it. Use a new virtual
environment when validating a pin change: pip does not remove packages that
are already installed, so they could hide a missing requirement.

## Updating the pins

The lock is generated with [uv], pinned with hashes in
`requirements-lock.txt` and generated from `requirements-lock.in`. Install
it into a separate environment that is not used for the checks, for example
under `.cache/`, which Git ignores:

```sh
python -m venv .cache/lock-generator
. .cache/lock-generator/bin/activate
python -m pip install --require-hashes --only-binary=:all: -r requirements-lock.txt
```

On Windows, activate the environment with the `Scripts` path from the
[setup table](#set-up-a-clean-checkout).

Change the exact version in `requirements-dev.in`, then regenerate the lock:

```sh
uv --no-config pip compile --universal --python-version 3.11 --generate-hashes --only-binary=:all: --upgrade-package <name> --output-file requirements-dev.txt requirements-dev.in
```

Without `--upgrade-package`, the generator keeps existing pins where
possible. Use `--upgrade` instead to refresh every transitive package. Run
the generator without package index environment overrides, so it uses the
default PyPI index. To update uv itself, change `requirements-lock.in` and
run the same command with `requirements-lock.in` and
`requirements-lock.txt`.

Before submitting an update:

1. Review the release notes of every changed package and any added
   dependency. Hashes prove that the downloaded files match the reviewed
   ones; they do not prove that a package is trustworthy.
2. Update the versions in the [pinned tools](#pinned-tools) table, and
   `minimum_pre_commit_version` in `.pre-commit-config.yaml` when pre-commit
   changes.
3. Install the new lock into a new virtual environment, then run
   `python -m pip check` and `pre-commit run --all-files`.
4. Regenerate the lock a second time without `--upgrade` options and
   confirm that the file does not change.

New releases of a pinned package version can add files with new hashes.
Regenerate the lock if an install reports a missing hash for a supported
platform.

## Dependabot updates

`.github/dependabot.yml` schedules Dependabot version updates for two
ecosystems:

| Ecosystem | Files | Schedule | Pull request |
| --- | --- | --- | --- |
| GitHub Actions | Action pins in `.github/workflows` | Monthly, releases at least seven days old | One `github-actions` group |
| pip | `requirements-dev.in`, `requirements-dev.txt`, `requirements-lock.in`, `requirements-lock.txt`, and `requirements-actions.txt` | Monthly, releases at least seven days old | One `python-tools` group |

These are the only dependency manifests that Dependabot updates. The
integration pins in `pins.json` are updated by hand, as described in
[update a pin](dependencies.md#update-a-pin). Dependabot security updates
are a repository setting, not part of this file. The
actionlint release in the workflow analyzers is not covered; update it as
described in [updating the analyzers](ci.md#updating-the-analyzers).

A Dependabot pull request is a proposal. Dependabot regenerates or edits the
hash-locked files with its own tools, so its result can differ from the
output of the pinned generator. Review it like a manual update before
merging:

1. Review the release notes of every changed package and any added
   dependency.
2. If a `.txt` lock changed but its `.in` file did not, set the new exact
   version in the `.in` file.
3. Regenerate each changed lock with the pinned generator, as described in
   [updating the pins](#updating-the-pins), without `--upgrade` options. If
   the result differs from the pull request, commit the regenerated file to
   the pull request branch.
4. For `requirements-actions.txt`, confirm that the file lists exactly the
   wheel hashes of the release.
5. For an action update, verify that the release tag resolves to the pinned
   commit and update the [action pins](ci.md#action-pins) table. If the new
   version is not covered by the allowed actions policy, a maintainer must
   update the policy first.
6. Update the [pinned tools](#pinned-tools) table, install the new lock into
   a new virtual environment, and run `python -m pip check` and
   `pre-commit run --all-files`.

Commits pushed to a Dependabot branch must be signed, like every commit
merged to `main`. Never merge a pull request whose lock differs from the
output of the pinned generator. The `quality` job installs every lock with
`--require-hashes`, but it does not compare a lock with the generator
output.

## Make a change

1. Create a branch from the current `main` as described in the
   [contribution guidelines].
2. Follow the [file conventions](#file-conventions).
3. Give each new file an SPDX header, or list it in `REUSE.toml` if it
   cannot carry one. See [licensing metadata](licensing.md).
4. Add notable changes to the `Unreleased` section of the
   [changelog](../CHANGELOG.md). Write each entry as a single line, prepend
   it to its category, and end it with the issue number, for example `(#1)`.
5. Run the [local checks](#run-the-local-checks), sign your commits, and
   open a pull request that follows the shared template. Pull requests are
   merged with a regular merge commit, as defined by the organization
   [governance baseline].

## Limitations

- The Python interpreter, pip, and `venv` come from the contributor's
  system and are outside the lock.
- No check compares a lock with the output of the pinned generator. The
  reviewer regenerates the lock, as described in
  [updating the pins](#updating-the-pins).
- A tool installed globally takes effect only if it appears before the
  virtual environment on `PATH`. Activate the environment so that the locked
  tools are used.
- The [hosted checks](ci.md) run on Linux only.
- [Dependabot updates](#dependabot-updates) do not cover the actionlint
  release, which is updated by hand.

[contribution guidelines]: https://github.com/OpenTLV/.github/blob/main/CONTRIBUTING.md
[governance baseline]: https://github.com/OpenTLV/.github/blob/main/docs/governance.md
[Using Python on Windows]: https://docs.python.org/3/using/windows.html
[about Execution Policies]: https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_execution_policies
[jsonschema]: https://python-jsonschema.readthedocs.io/
[pre-commit]: https://pre-commit.com/
[pre-commit-hooks]: https://github.com/pre-commit/pre-commit-hooks
[yamllint]: https://yamllint.readthedocs.io/
[pymarkdownlnt]: https://pymarkdown.readthedocs.io/
[REUSE]: https://reuse.software/
[uv]: https://docs.astral.sh/uv/
