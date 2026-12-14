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

### Repository layout

The repository root holds only repository-wide metadata and configuration.
Documentation belongs in `docs/` and license texts in `LICENSES/`. `build/`
is the local scratch directory, for example `build/issue_5/` for the build
output, test logs, and scratch files of a task; Git ignores it, so it can be
removed at any time.

Add a new top-level directory together with the first maintained file that
needs it, and list it in the
[README layout table](../README.md#repository-layout). Do not add empty
placeholder directories or `.gitkeep` files for planned work.

### Check the file conventions

Stage your changes, then run these commands from the repository root in a
POSIX shell, such as Git Bash on Windows. Each command prints nothing when
the staged files follow the conventions:

```sh
# Whitespace errors in any staged file
git diff --cached --check "$(git hash-object -t tree /dev/null)"
# CRLF or mixed line endings in the index or the working tree
git ls-files --eol | grep -E '[iw]/(crlf|mixed)'
# Tracked files that an ignore rule matches
git ls-files --cached --ignored --exclude-standard
# Files with the executable bit
git ls-files --stage | grep '^100755'
```

The first command compares the staged files with the empty tree, so it
reports trailing whitespace, a space before a tab in the indentation, and
blank lines at the end of a file anywhere in the repository. Compare its
output with the conventions above; a file listed by the last command needs a
`#!` line.

Judge the result by the output, not the exit status: `grep` exits with
status 1 when it finds nothing.

After changing `.gitattributes`, run `git add --renormalize .` and confirm
with `git status` that it stages no unexpected changes. A checkout made
before the change can still have working files with CRLF, which
`git ls-files --eol` reports as `w/crlf`. When `git diff -- <path>` shows no
local changes for such a file, delete it and restore it from the index:

```sh
rm <path>
git restore <path>
```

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
- The file convention checks above use only Git and run manually. They do
  not detect a missing final newline, a byte order mark, or a non-UTF-8
  encoding, and Markdown and YAML style is not checked. Automated checks
  for these are introduced in #6.
- No hosted checks run on pull requests yet. They are introduced in #7.

[contribution guidelines]: https://github.com/OpenTLV/.github/blob/main/CONTRIBUTING.md
[governance baseline]: https://github.com/OpenTLV/.github/blob/main/docs/governance.md
[Using Python on Windows]: https://docs.python.org/3/using/windows.html
