<!--
SPDX-FileCopyrightText: 2026 Marek Cingel
SPDX-License-Identifier: MIT
-->

# Developing OpenTLV TestLab

This guide takes a contributor from a clean checkout to a ready pull request.
It applies only to OpenTLV/opentlv-testlab. The shared
[contribution guidelines] define branch names, commit messages, pull
requests, labels, and changelog entries for every OpenTLV repository.

The repository does not contain any TestLab implementation yet, so there is
nothing to build or run. Python is needed only to run the licensing check;
it does not select the implementation language of TestLab.

## Prerequisites

- [Git](https://git-scm.com/), with commit signing configured as described
  in the [contribution guidelines].
- CPython 3.11 or later with `pip` and `venv`, for the licensing check.
- Network access to GitHub to clone, and to PyPI to install the REUSE tool.

On Windows, the `python` command can be an alias that opens the Microsoft
Store. Use the `py` launcher described in [Using Python on Windows] if
`python --version` does not print a version. On Debian and Ubuntu, install
the `python3-venv` package.

## Set up a clean checkout

```sh
git clone https://github.com/OpenTLV/opentlv-testlab.git
cd opentlv-testlab
```

## Check the licensing metadata

Create a virtual environment in `.venv/`, which Git ignores, and activate
it:

| Shell | Commands |
| --- | --- |
| Linux and macOS | `python -m venv .venv` then `. .venv/bin/activate` |
| Windows PowerShell | `python -m venv .venv` then `.venv\Scripts\Activate.ps1` |
| Git Bash on Windows | `python -m venv .venv` then `. .venv/Scripts/activate` |

Install the REUSE tool and check the repository:

```sh
python -m pip install "reuse[charset-normalizer]==6.3.0"
reuse lint
```

A clean checkout passes the check. The `charset-normalizer` extra lets REUSE
detect file encodings without the system libmagic library. See
[licensing metadata](licensing.md) for the rules that the check enforces.

Before opening a pull request, also run `git diff --check origin/main` to
find whitespace errors that the change introduces.

## Make a change

1. Create a branch from the current `main` as described in the
   [contribution guidelines].
2. Give each new file an SPDX header, or the metadata described in
   [files without comment syntax](licensing.md#files-without-comment-syntax).
3. Add notable changes to the `Unreleased` section of the
   [changelog](../CHANGELOG.md). Write each entry as a single line, prepend
   it to its category, and end it with the issue number, for example `(#1)`.
4. Run the checks above, sign your commits, and open a pull request that
   follows the shared template. Record the checks you ran locally and their
   results in the pull request. Pull requests are merged with a regular
   merge commit, as defined by the organization [governance baseline].

## Limitations

- The REUSE tool is pinned to an exact version but installed without hashes,
  and its dependencies are not pinned. Hash-locked contributor tools and
  pre-commit hooks are introduced in #6.
- Markdown, YAML, and whitespace conventions are not checked automatically
  yet. Editor and line ending rules are introduced in #5.
- No hosted checks run on pull requests yet. They are introduced in #7.

[contribution guidelines]: https://github.com/OpenTLV/.github/blob/main/CONTRIBUTING.md
[governance baseline]: https://github.com/OpenTLV/.github/blob/main/docs/governance.md
[Using Python on Windows]: https://docs.python.org/3/using/windows.html
