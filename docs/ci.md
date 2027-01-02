<!--
SPDX-FileCopyrightText: 2026 Marek Cingel
SPDX-License-Identifier: MIT
-->

# Continuous integration

This document describes the GitHub Actions workflows of OpenTLV TestLab,
what each one checks, how their security is restricted, and how to
reproduce them locally. The Fixed TLV job builds the native adapter and
runs Probe against the pinned Corpus. Full CI runs every check for one
exact revision, and the Release workflow calls it for a release candidate.

## Workflows

| Workflow | File | Triggers | Job (check name) | Checks |
| --- | --- | --- | --- | --- |
| Quality | `.github/workflows/quality.yml` | Pull requests targeting `main`, pushes to `main`, manual dispatch, calls from Full CI | `quality` | Installs the hash-locked contributor tools, runs `pip check`, and runs every pre-commit hook on all files |
| Workflow analyzers | `.github/workflows/workflow-analyzers.yml` | Pull requests targeting `main`, pushes to `main`, manual dispatch, calls from Full CI | `workflow-analyzers` | Checks every workflow with actionlint, and every workflow and the Dependabot configuration with zizmor |
| Fixed TLV conformance | `.github/workflows/fixed-e2e.yml` | Pull requests targeting `main`, pushes to `main`, manual dispatch, calls from Full CI | `fixed-e2e`, `go-tlv`, `tlv-rs (ubuntu-24.04)`, `tlv-rs (windows-2022)`, `tlv-codec (ubuntu-24.04)`, `tlv-codec (windows-2022)`, `uttlv`, `jhuster-java`, `jhuster-c` | Builds adapters, checks their protocols, runs Probe and replays the uttlv key iteration |
| Findings workflow | `.github/workflows/findings-workflow.yml` | Pull requests targeting `main`, pushes to `main`, manual dispatch, calls from Full CI | `findings-workflow` | Verifies the findings and known-defect workflow with synthetic evidence, and retains it |
| Full CI | `.github/workflows/full-ci.yml` | Manual dispatch, calls from the Release workflow | `quality / quality`, `workflow-analyzers / workflow-analyzers`, `fixed-e2e / fixed-e2e`, `findings-workflow / findings-workflow`, `full-ci` | Runs the four workflows above for one exact revision, with the online zizmor audits, then requires all four to pass and records the evidence; see [Full CI](#full-ci) |
| Release | `.github/workflows/release.yml` | Manual dispatch on `main` | `candidate`, Full CI, `assets`, `release-gate`, `attest`, `publish` | Requires the reviewed candidate, runs Full CI for it, builds and verifies the release assets, and only with `publish` attests the assets, signs the tag, and publishes the Release; see [releasing](releasing.md#release-workflow) |

The tlv-rs and tlv-codec matrices include Windows Server 2022 x64. The other jobs
run on GitHub-hosted Ubuntu 24.04 x86-64 runners with CPython
3.11, the oldest release that the contributor tools support. A pull request
run checks the merge commit of the pull request with `main`. A push run
checks the resulting commit on `main`. To check a branch on demand, use
**Run workflow** on the workflow's page under **Actions**.

`quality` is the first gate: it runs the same checks as the
[local checks](development.md#run-the-local-checks), so a change that passes
locally passes in CI. `workflow-analyzers` runs alongside it and covers the
workflow files, which no pre-commit hook checks for GitHub Actions
semantics.

### Fixed TLV conformance

The [jhuster-java job](jhuster-tlv.md#reproduce-the-java-run) compiles the pinned
Jhuster/TLV Java source with the runner's JDK 21, exercises the adapter protocol
and runs the complete selection on Linux. It judges the strict keyed lookup of
the last occurrence and reports the sequence decode as unsupported. It retains
the Probe report, Java toolchain identity, TestLab revision, pins and declarations
in `jhuster-java-ubuntu-24.04-<run ID>-<attempt>`.

The [jhuster-c job](jhuster-tlv.md#reproduce-the-c-run) compiles the pinned
Jhuster/TLV C source with the runner's GCC, exercises the adapter protocol and runs
the complete selection with the valid-input lookups on Linux. It judges only the
valid-input lookup of the first occurrence and reports the strict lookups and the
sequence decode as unsupported. It retains the Probe report, GCC identity, TestLab
revision, pins and declarations in `jhuster-c-ubuntu-24.04-<run ID>-<attempt>`.

The [uttlv job](uttlv.md#reproduce-the-runs) verifies the pinned wheel, exercises
the adapter protocol, checks the eligible coverage and runs a smoke scope of six
cases on Linux. The smoke scope is not a complete conformance run. The job also
compares the iteration order of the keys with its retained record. It retains the
smoke report, Python identity, TestLab revision, pins and declarations in
`uttlv-ubuntu-24.04-<run ID>-<attempt>`.

The [go-tlv job](go-tlv.md#reproduce-the-protocol-checks) verifies the
module identity, exercises every width/order combination, checks the
coverage beyond Rust and validates a four-case Probe smoke report on Linux.
It retains the smoke report, Go toolchain identity, TestLab revision, pins,
declarations and `go.sum` in `go-tlv-ubuntu-24.04-<run ID>-<attempt>`.

The [tlv-rs matrix](tlv-rs.md) verifies the locked Rust build, both protocol
transcripts and the pinned selection on each platform. Each matrix job retains
its Probe report, Rust toolchain identity, TestLab revision, pins, declarations
and Cargo lockfile in `tlv-rs-<runner>-<run ID>-<attempt>`.

The [tlv-codec matrix](tlv-codec.md#reproduce-the-protocol-checks) verifies
the locked crate identity, exercises every width/order combination, checks
the eligible coverage and runs a four-case Probe smoke scope on each
platform. The smoke scope is not a complete conformance run. Each matrix
job retains its smoke report, Rust toolchain identity, TestLab revision,
pins, declarations and Cargo lockfile in
`tlv-codec-<runner>-<run ID>-<attempt>`.

Every job checks its report as [evidence of exactly one run](fixed-execution.md#evidence-of-each-run).
The OpenTLV candidate runs are manual, and the direct experiments have no
Probe report.

`fixed-e2e` uses GCC and G++ 13 and the
[clean-checkout build](dependencies.md#build-from-a-clean-checkout).
It checks the Probe and Corpus commits and installed Probe contracts,
verifies the OpenTLV archive during configuration, then invokes the
[documented Probe command](fixed-execution.md) on the 410 checks of the
strict sequence decode and the 288 checks of the strict lookups, which the
adapter does not support, with the
[known-defect declarations](known-defects.md) of `known-defects.json`.
Before the run, it checks that
[old and mixed dependencies](dependencies.md#compatibility-check) fail and
exercises the adapter protocol and its declared support, and the
[native support](dependencies.md#native-opentlv-adapters) through a C99 client. It also reads the
declarations with the pinned Probe package through the tests of the
declaration check, which cannot be skipped in this job. The
[evidence tests](../tests/test_fixed_evidence.py) then confirm that swapped,
stale, incomplete and incompatible reports are rejected.

**Job outcome.** The Probe step returns the CLI exit status. An unresolved
mismatch (3), an execution failure, zero judged checks, a stale required
declaration or missing evidence for one (1), or a CLI error, including an
invalid declaration document (2), fails the job. A failed check that a
reviewed declaration matches exactly keeps its `fail` verdict and does not
fail the job on its own. Report verification and evidence upload also
run after a failure. A missing report after a successful run, invalid
evidence, or an upload error fails the job in its own step.

**Results.** The run summary shows the
[results of each request](request-results.md) for every adapter report. Keyed
lookup and sequence decoding are never added up.

**Evidence.** Open the run summary and download
`fixed-e2e-<run ID>-<attempt>`. The artifact contains the available files
from the following table. A setup failure can leave only build provenance.

| File | Contents |
| --- | --- |
| `pins.json`, `provenance.txt` | Dependency pins, TestLab commit, run attempt URL, compiler and CMake versions, checked-out dependency commits |
| `known-defects.json` | The known-defect declarations that the run passed to Probe |
| `probe-exit.txt` | Process exit status of the direct Probe invocation |
| `fixed-report.json` | Original report bytes, version 5, including session diagnostics, per-check observations, support, finding dispositions, declaration outcomes, counts and reproduction command |
| `fixed-selection.tsv` | Check IDs, definition digests and lifecycle states printed by the pinned Probe CLI |

The [evidence check](../tests/fixed_evidence.py) validates the report
identity and schema, its declaration references, protocol records,
revisions, platform, command, the complete Corpus snapshot and selection. It
requires a judged result for every reviewed check, so a lost check fails even
when the totals stay the same. It also checks that the report records the
committed declarations unchanged, that only a current declaration makes a
failure known, and that `provenance.txt` names the same revisions; see
[evidence of the run](known-defects.md#evidence-of-the-run). Probe supplies
every verdict, disposition, and declaration outcome.

The [local execution of the complete dataset](fixed-execution.md#complete-dataset-local-execution)
passed all 282 checks of the previous Corpus pin with exit code 0.

Full CI returns the artifact name to the Release workflow, which packages
these six files unchanged as the evidence asset of the release; see
[release contents](releasing.md#release-contents).

**Merge gating.** `fixed-e2e` is a visible check that is not required for
merge. The [triage policy](triage.md) defines how a failure is classified,
and how a run that may expose a vulnerability is handled. See
[merge gating](#merge-gating) for the reassessment.

### Findings workflow

`findings-workflow` fetches the pinned Probe and Corpus revisions, installs
the pinned Probe package, and runs the compatibility check of
`fixed-e2e`, without the native build. It then runs
`python tests/findings_workflow.py`, which takes a synthetic finding
through the whole workflow in eight Probe runs: new, reproduced, tolerated,
beside a new finding, changed, declared again, fixed, and without its
declaration. Probe's scripted stub adapter answers for the fictional
`example-tlv`, so no real library runs. TestLab's registry, reproduction,
report, and declaration checks are applied to the evidence of each run;
see [findings workflow verification](findings-workflow.md).

**Job outcome.** Any Probe result, record, reproduction, declaration check,
or report that differs from the expected one fails the job. A failed stage
stops the script, and the later stages do not run.

**Evidence.** The run summary shows the table of the stages. The artifact
`findings-workflow-<run ID>-<attempt>` contains the synthetic evidence of
each stage, the record, the reproduction, and the rendered report. A step
before the upload checks that the evidence directory holds only those
files and no credential, and the upload runs only when that check passes;
see [public artifact handling](findings-workflow.md#public-artifact-handling).

### Quality

The `quality` job runs:

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install --require-hashes --only-binary=:all: -r requirements-dev.txt
python -m pip check
pre-commit run --all-files --show-diff-on-failure
```

Every hook is a `language: system` hook that runs a tool from the lock, so
the job downloads only the locked wheels from PyPI. A hook that fails or
modifies a file fails the job, and `--show-diff-on-failure` prints the
change it would make. The workflow files are YAML, so `yamllint` checks
their syntax and style in this job too.

### Workflow analyzers

The `workflow-analyzers` job checks every `.yml` and `.yaml` file in
`.github/workflows` with two pinned analyzers, and `.github/dependabot.yml`
with zizmor:

| Tool | Version | Installation | Checks |
| --- | --- | --- | --- |
| [actionlint] | 1.7.12 | Release archive for Linux x86-64, verified against a SHA-256 hash in the workflow | Workflow syntax, expressions and their types, job dependencies, and untrusted input in `run` scripts |
| [zizmor] | 1.33.1 | Wheel from `requirements-actions.txt`, installed with `--require-hashes` | Security issues such as template injection, credential persistence, excessive permissions, unpinned actions, and dangerous triggers in workflows; a missing or short update cooldown in the Dependabot configuration |

The job runs:

```sh
actionlint -shellcheck= -pyflakes=
zizmor --offline --strict-collection --collect=workflows,dependabot .
```

- **actionlint.** The optional ShellCheck and Pyflakes integrations are
  disabled, so the result does not depend on tools preinstalled on the
  runner. Every other check stays enabled. The archive is downloaded from a
  fixed release URL, and the job fails before running it if its hash
  differs.
- **zizmor offline.** Pull requests and manual runs use offline mode, so
  they make no GitHub API calls and need no token. `--strict-collection`
  fails the run when a workflow cannot be parsed.
- **zizmor online.** Pushes to `main`, and Full CI through the `online`
  input of the reusable workflow, run zizmor without `--offline`. The
  online step receives the job's read-only `GITHUB_TOKEN` as `GH_TOKEN` and
  adds the audits that query GitHub, such as `impostor-commit`, which
  rejects a pinned commit that is not part of the action's repository, and
  `ref-version-mismatch`, which rejects a version comment that does not
  match the pinned commit.
- **Thresholds.** Both tools fail on any finding at their default settings.
  No `--min-severity` or similar option, configuration file, or
  `continue-on-error` weakens them. The only suppressions are the ones
  listed in [suppressions](#suppressions).
- **Separate tools.** `requirements-actions.txt` is separate from the
  contributor lock, and the `quality` job does not install it. zizmor has
  no Python dependencies. The file lists the hashes of every wheel
  published for the pinned release, so it installs on Linux, Windows, and
  macOS. It lists no source distribution hash, because the install is
  binary-only.

Fix a finding instead of suppressing it. If an exception is unavoidable,
use an inline `# zizmor: ignore[<rule>]` comment on the affected line, never
a configuration file or a whole-rule ignore. Record the security rationale
next to the comment and in this document, and describe the remaining risk
in the pull request.

#### Suppressions

| Location | Rule | Rationale |
| --- | --- | --- |
| The four `uses:` lines of `.github/workflows/full-ci.yml`, and the `uses:` line of the `full-ci` job in `.github/workflows/release.yml` | `self-repository` | zizmor asks for the `$/` syntax for a reusable workflow of the same repository, and actionlint 1.7.12 rejects that syntax. Both syntaxes load the called workflow from the caller's commit, so `./` runs the same code. Revisit the exception when updating actionlint |

#### Running the analyzers locally

Install zizmor into the activated contributor virtual environment, then run
it from the repository root:

```sh
python -m pip install --require-hashes --only-binary=:all: -r requirements-actions.txt
zizmor --offline --strict-collection --collect=workflows,dependabot .
```

For actionlint on Linux x86-64, run the commands of the `Install actionlint`
and `Check workflow correctness` steps in
`.github/workflows/workflow-analyzers.yml` from the repository root. On
other platforms, download the archive for the platform from the same
[actionlint release], compare its SHA-256 hash with
`actionlint_1.7.12_checksums.txt` from that release, and run
`actionlint -shellcheck= -pyflakes=` from the repository root. The
`.cache/` directory is ignored by Git.

actionlint finds the workflows through the enclosing Git repository. To
check a workflow outside this repository, such as a test file in `build/`,
pass its path as an argument.

#### Updating the analyzers

- **actionlint.** Review the release notes. Update the version in the
  archive URL and the SHA-256 hash in the workflow together, taking the hash
  from the release's checksums file. Never install with a mutable installer
  script or trust only a checksum downloaded in the same CI run.
- **zizmor.** Review the release notes. Update the version and replace every
  hash in `requirements-actions.txt` with the wheel hashes that the
  [PyPI JSON API] reports for the new release. Keep the installation
  binary-only and hash-checked, and review any new dependency before adding
  it. Dependabot proposes zizmor updates; review them as described in
  [Dependabot updates](development.md#dependabot-updates).

Run both analyzers on every workflow after an update, review new findings,
and update the versions in this document.

## Full CI

Full CI validates one exact revision with every check of the repository
and records the evidence. It runs in two ways:

- **Manual dispatch.** In **Actions → Full CI → Run workflow**, select the
  branch whose tip is the candidate.
- **Call.** The [Release workflow](releasing.md#release-workflow) calls
  `./.github/workflows/full-ci.yml`. The candidate is the commit of the
  calling run.

Full CI does not run on pull requests or pushes, which run the same jobs as
separate workflows.

| Order | Job | Runs | Result |
| --- | --- | --- | --- |
| 1 | `quality`, `workflow-analyzers`, `fixed-e2e`, `findings-workflow` | In parallel; `workflow-analyzers` with the online zizmor audits | Each as in its own workflow |
| 2 | `full-ci` | After all four, whatever their result, unless the run is cancelled | Fails unless all four succeeded and `fixed-e2e` returned its evidence artifact, then records the evidence |

After the four jobs succeed, the `full-ci` job writes the repository,
candidate SHA, ref, whether the ref is `main`, event, workflow and its ref,
run URL and attempt, and the evidence artifact name to the run summary. It
returns the candidate SHA as `candidate-sha` and the artifact name as
`evidence-artifact`, which the Release workflow checks and uses.

A Full CI result qualifies a candidate only when the run belongs to this
repository, its workflow is Full CI or the Release workflow, its head SHA
is the candidate, and its `full-ci` job concluded `success`. A passing pull
request check on another commit, a skipped job, or a run without a
successful `full-ci` job does not qualify a candidate.

Full CI reports the called jobs as `<caller job> / <job>`, such as
`fixed-e2e / fixed-e2e`, and its own job as `full-ci`. Full CI does not run
on pull requests, so no ruleset requires these names.

## Check names

The job names `quality` and `workflow-analyzers` are the check names that
GitHub reports. GitHub Actions reports them as check runs of the GitHub
Actions app, the expected source for a required check. Keep the job names
stable: renaming a job changes the check name and breaks any ruleset that
requires it. Before renaming a required job, change the ruleset in the same
pull request, or the pull request cannot merge.

The `main` ruleset, activated in #9, is described in the
[governance record](governance.md#ruleset). It requires the check names and
the source app as GitHub reports them for a pull request run, not as they
appear in the workflow files. Read both from the check runs of a pull
request commit:

```sh
gh api repos/OpenTLV/opentlv-testlab/commits/<SHA>/check-runs --jq '.check_runs[] | {name, app: .app.slug, app_id: .app.id, conclusion}'
```

The [governance record](governance.md#actions-and-dependency-security)
lists the names and the source that were observed.

CodeQL default setup also analyzes the workflows and reports code scanning
checks. It is configured in the repository settings rather than in a
workflow file, and it is not a required check; see the
[governance record](governance.md#actions-and-dependency-security).

## Merge gating

The `main` ruleset requires `quality` and `workflow-analyzers`; see the
[governance record](governance.md#ruleset). `fixed-e2e` and
`findings-workflow` report visible checks that are not required for merge.
No workflow or pull request changes the ruleset: a maintainer changes it in
the repository settings, and the governance record lists the result.

The rollout of `fixed-e2e` in #23 deferred the decision until triage was
ready. #40 reassessed it on 2026-12-16:

| Prerequisite | State |
| --- | --- |
| Failures are classified, assigned, and screened for security impact | Ready: [triage policy](triage.md), #35 |
| Disclosed findings are recorded, reproduced, reported, and listed | Ready: [findings registry](findings-registry.md), [reproduction and upstream reporting](reporting.md), [Bugs and Findings report](bugs-and-findings.md), #36 to #38 |
| A confirmed, non-security defect can be tolerated without hiding a new one | Ready: [known-defect declarations](known-defects.md), #39 |
| The workflow works end to end with the pinned Probe | `findings-workflow`, #40. Ready after its first passing runs on a pull request and on `main` |

Requiring each check would have these effects:

- **`fixed-e2e`.** A new or changed finding of OpenTLV, a stale
  declaration, a pin that breaks the build, or an execution error blocks
  every merge until a pull request resolves it. That pull request can
  declare a confirmed, non-security defect. It cannot declare a potential
  vulnerability, because a declaration is public, and
  [private handling](triage.md#private-handling) allows no public pull
  request or rerun about it. The check then blocks every merge until the
  fix is pinned, and the ruleset has no bypass.
- **`findings-workflow`.** It uses no real library, so it fails only when
  TestLab's tools, the workflow, or a pin is broken, which the pull request
  that caused it must fix.
- **Both.** Each depends on GitHub to clone Probe and the Corpus, and on
  PyPI for Probe's dependencies, so an outage of either service blocks
  merges.

Recommendation: require both checks, after each has passed on a pull
request head and on `main` at the current pins, as the organization
[ruleset guidance] requires. Blocking merges while a potential
vulnerability is handled privately fails closed. If a maintainer decides to
lift a requirement during such a block, they record the reason in the
private channel, and restore it with the pin of the fix.

The decision and the ruleset change belong to the maintainer. Until then,
the ruleset is unchanged and both checks stay visible but not required. The
job names are the check names; keep them stable, as
[check names](#check-names) describes.

## Failure propagation

- Every `run` step uses `bash` with `-e` and `-o pipefail`, set through
  `defaults.run.shell`, so the first failing command ends the step with its
  exit status.
- No step uses `continue-on-error`, and no command masks an exit status.
- `pip install --require-hashes` fails when a downloaded file does not match
  a locked hash, and `pip check` when an installed package has a missing or
  incompatible dependency.
- pre-commit exits with a non-zero status when any hook fails or modifies a
  file.
- `sha256sum --check --strict` fails when the actionlint archive does not
  match the pinned hash. actionlint fails when it reports an error or cannot
  parse a workflow, and zizmor when it reports a finding or, with
  `--strict-collection`, cannot load a workflow.
- The online zizmor step fails before running zizmor if `GH_TOKEN` is empty,
  so a missing token cannot silently skip the online audits.

## Security controls

| Control | Setting |
| --- | --- |
| Token permissions | `contents: read` at the workflow level. Only the `attest` job of the Release workflow requests more: `id-token: write` and `attestations: write`, to sign and store the build provenance. The repository default is also read-only |
| Checkout credentials | `persist-credentials: false`, so later steps cannot use the token |
| TestLab commit | `ref: ${{ github.sha }}`, the exact commit of the run |
| Action pins | Every action pinned to a full commit SHA, with the release tag in a comment; see [action pins](#action-pins) |
| Allowed actions | The workflows use `actions/checkout`, `actions/setup-python` and `actions/upload-artifact`. The Release workflow also uses `actions/download-artifact`, `actions/attest-build-provenance` with the `actions/attest` commit that it pins, and `actions/create-github-app-token`. The repository policy must permit their pins; see [publisher settings](releasing.md#publisher-settings) |
| Triggers | `pull_request` runs contributor code without secrets and with a read-only token, including from forks; `pull_request_target` and `workflow_run` are not used. Full CI and the Release workflow run only on a manual dispatch or a call from this repository |
| Fork pull requests | Workflows from external contributors run only after a maintainer approves them |
| Secrets | Only the `publish` job of the Release workflow uses secrets, the release App key and the signing key, from the `release` environment, which only `main` can deploy to. The online zizmor step uses only the read-only `GITHUB_TOKEN`, on pushes to `main` and in Full CI |
| Downloads | The contributor tools and zizmor are installed by hash and binary-only. actionlint is checked against a pinned SHA-256 hash before it runs |
| Timeouts | Fifteen minutes for `fixed-e2e` and the release `assets` job, ten minutes each for `quality`, `workflow-analyzers`, `findings-workflow`, and `publish`, and two to five minutes for the other release and Full CI jobs |
| Concurrency | A new push to a pull request cancels its older runs. Pushes to `main`, manual runs, Full CI, and release runs keep their own runs. Publication runs in one `release-publication` group across versions and is never cancelled |
| Runners and caches | GitHub-hosted ephemeral runners with no dependency cache |

Keep these controls when changing a workflow. Never expose secrets or a
token with write access to a job that runs pull request code.

### Action pins

| Action | Version | Commit |
| --- | --- | --- |
| `actions/checkout` | v7.0.1 | `3d3c42e5aac5ba805825da76410c181273ba90b1` |
| `actions/setup-python` | v7.1.0 | `6d4fd22b20465ccc0f7354476588e8df7c9ca0e0` |
| `actions/upload-artifact` | v7.0.2 | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` |
| `actions/download-artifact` | v8.0.2 | `9000827ccba6bdab643e8b6fd33ac0654aef8333` |
| `actions/attest-build-provenance` | v4.2.2 | `4d101475d8b20a2381f78447822ac1eab6504dd8` |
| `actions/create-github-app-token` | v3.5.0 | `acaece7d8da19e4b5d04e168913c70a76932682e` |

`git ls-remote` verified the checkout and setup-python tags on 2026-12-14,
the upload-artifact tag on 2026-12-15, the download-artifact and
attest-build-provenance tags on 2026-12-21, and the create-github-app-token
tag on 2027-01-02.
`actions/attest-build-provenance` v4.2.2 runs `actions/attest` at
`508db95dd578ae2727ebd6217d5ba78e4fbda05d` (v4.2.1). Dependabot proposes
action updates monthly; see [Dependabot updates](development.md#dependabot-updates).
To update an action, by hand or in a Dependabot pull request, review its
release notes, verify that the new tag resolves to the commit you pin, then
update the SHA and the version comment in every workflow and this table
together. If the new version is not covered by the allowed actions policy,
a maintainer must update the policy first.

```sh
git ls-remote https://github.com/actions/checkout refs/tags/v7.0.1
```

## Limits

- CI runs only on Ubuntu 24.04 x86-64. The hygiene, JSON, TOML, YAML,
  Markdown, and REUSE checks do not depend on the platform; local runs on
  Windows and other systems are not repeated in CI.
- actionlint runs without ShellCheck and Pyflakes, so `run` scripts are not
  checked for shell or Python errors.
- actionlint checks the inputs of an action only for references that its
  built-in data knows, such as `actions/checkout@v4`. It does not check the
  inputs of an action pinned to a commit SHA, so the inputs of the pinned
  actions are checked only by review.
- A pull request runs the workflows from its own branch, so a change to a
  workflow can weaken the check that the same pull request reports. Review
  workflow changes in the pull request diff.
- The online zizmor audits run only on pushes to `main` and in Full CI, so
  an impostor commit or a mismatched version comment is reported only after
  merging.
- Pull requests do not run Full CI or the Release workflow, so a change to
  either, or a missing allowed action, appears only in a manual or release
  run. Rehearse a release with `publish` off after such a change; see
  [rehearse a release](releasing.md#rehearse-a-release).

[actionlint]: https://github.com/rhysd/actionlint
[actionlint release]: https://github.com/rhysd/actionlint/releases/tag/v1.7.12
[zizmor]: https://docs.zizmor.sh/
[PyPI JSON API]: https://pypi.org/pypi/zizmor/json
[ruleset guidance]: https://github.com/OpenTLV/.github/blob/main/docs/governance.md#import-the-main-protection-ruleset
