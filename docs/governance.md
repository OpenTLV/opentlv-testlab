<!--
SPDX-FileCopyrightText: 2026 Marek Cingel
SPDX-License-Identifier: MIT
-->

# Repository governance

This record describes how changes reach `main` in OpenTLV/opentlv-testlab
and which GitHub settings maintainers have verified. It applies the
organization [governance baseline] and [adoption guide]. Dated entries are
evidence from the stated day, not a guarantee of current settings.

## Repository

On 2026-12-14, the [repository API] reported a public, non-archived
repository with `main` as the default branch, the description "Testing,
benchmarking, and interoperability validation of TLV libraries and
implementations.", and no topics. A clone reported the `sha1` object format.
GitHub detected the license as `MIT`.

## Community defaults

The repository inherits the organization's contribution, conduct, security,
and support policies, all five issue forms, and the pull request template.
There are no local overrides. Adding a local community file or any local
`.github/ISSUE_TEMPLATE` content replaces the inherited default, so record
such a change here.

On 2026-12-14, the [community profile] linked the shared code of conduct,
contribution guidelines, and pull request template, and the local README and
license. Pull request #11 opened with the shared pull request template.

| Issue form | Default in this repository |
| --- | --- |
| Bug report | `bug` label |
| Feature request | `enhancement` label |
| Task | `Task` organization issue type |
| Chore | `chore` label |
| Epic | `Epic` organization issue type |

On 2026-12-14, maintainer screenshots of the issue chooser showed all five
inherited issue forms and the security reporting and support entries.
Issue #1 has the `Epic` issue type and issue #3 the `Task` issue type. The
[repository labels] included `bug`, `enhancement`, `chore`, and
`documentation`, which the shared forms and contribution guidelines use. The
remaining GitHub default labels are kept for triage.

The `dependencies` label did not exist. Dependabot creates it for its first
pull request unless a maintainer creates it earlier. The targets of the
security reporting and support links were not opened.

## Merging to main

Use a pull request with signed commits and resolve review conversations
before merging. Use a regular merge commit to preserve the branch history.
The [`main` ruleset](#ruleset) enforces these rules.

Maintainer screenshots on 2026-12-14 showed these merge settings:

| Setting | Value |
| --- | --- |
| Merge commits | Allowed |
| Squash merging | Disabled |
| Rebase merging | Disabled |
| Auto-merge | Disabled |
| Automatically delete head branches | Enabled |

The unauthenticated [repository API] does not report merge settings.

### Ruleset

Before #9, on 2026-12-14, the [ruleset inventory including organization
rules] and the [effective rules for main] were empty, and the [branch API]
reported `main` as unprotected. The maintainer screenshots showed no classic
branch protection either.

In #9, after the [hosted checks](#hosted-checks) from #7 had reported on a
pull request, the maintainer activated the `main-protection` repository
ruleset, ID 29479260, on 2026-12-14. A maintainer screenshot confirmed the
activation. The [main ruleset] API reported it as created at 13:22 UTC and
last updated at 14:10 UTC, with these rules:

| Rule | Setting |
| --- | --- |
| Enforcement | Active |
| Target | `refs/heads/main` only, no exclusions |
| Signed commits | Required |
| Pull request | Required, with zero approving reviews and conversation resolution required. Code Owner review, last-push approval, and dismissal of stale reviews are disabled |
| Allowed merge methods | Merge commit only |
| Required status checks | `quality` and `workflow-analyzers`, each from the GitHub Actions app, ID 15368. The branch must be up to date with `main`, and the checks are also enforced when the branch is created |
| Force pushes | Blocked |
| Branch deletion | Blocked |
| Linear history | Not required |
| Bypass list | Empty |

These rules follow the [governance baseline] for a solo maintainer. The
pull request rule also reports
`require_extra_approval_for_unattributed_changes: true`, a parameter that the
baseline does not cover. Its effect with zero required approvals was not
examined.

The same day, the [ruleset inventory including organization rules] listed
only `main-protection`, and the [effective rules for main] listed the five
rules above, all from ruleset 29479260, so no organization or other ruleset
applies to `main`. The [branch API] reported `main` as protected, with
classic branch protection still disabled. The unauthenticated [main ruleset]
API omits the bypass list. The maintainer's authenticated response, recorded
in #9, reported `bypass_actors` as an empty array.

The ruleset permits only merge commits, whatever the repository merge
settings allow. Squash and rebase merging also remain disabled in those
settings, as shown under [merging to main](#merging-to-main).

#### Merge under the ruleset

Pull request #18 was the first merge under the active ruleset. On
2026-12-14 at 14:41 UTC it merged as `04a6120`, a regular merge commit that
GitHub committed and signed. The [merge commit] API reported it as verified
with reason `valid`. Its parents are `0a4b864`, the head of `main` when the
pull request merged, and `3cb3ee4`, the pull request head, so the merge
preserved the branch commit. The [commits API] reported `3cb3ee4` as
verified with reason `valid` as well. The pull request was up to date with
`main`, because its base was `0a4b864`.

| Commit | `quality` | `workflow-analyzers` |
| --- | --- | --- |
| `3cb3ee4`, head of pull request #18 | Passed, [run 49311762737] | Passed, [run 49311761865] |
| `04a6120`, the merge of #18 | Passed, [run 49311972356] | Passed, [run 49311972378] |

The [check runs of the pull request #18 head] and the
[check runs of the #18 merge commit] reported both checks from the
`github-actions` app, ID 15368, the source that the ruleset requires.

#### Enforcement not tested

The successful merge shows that a signed pull request with passing checks
can use a regular merge under the ruleset. No change was made to test that
the ruleset rejects anything. The [governance baseline] allows such tests
only on authorized disposable refs or in a sandbox repository, never on
`main`, and none was authorized. The following remain unverified and rest on
the saved and effective rule configuration only:

- A direct push to `main` is rejected.
- A push of an unsigned commit is rejected.
- A pull request with a missing or failing required check cannot merge.
- A pull request that is behind `main` cannot merge.
- A pull request with an unresolved review conversation cannot merge.
- A force push to `main` and deletion of `main` are rejected.
- The commits of a Dependabot pull request are signed and can merge under
  the ruleset.
- The effect of `require_extra_approval_for_unattributed_changes`.

Change the ruleset only with maintainer approval, and record the date, the
change, and the evidence here.

### Commit signatures

On 2026-12-14, the [commits API] reported the initial commit `074e69a`, the
only commit on `main`, as verified with reason `valid`. It was committed by
GitHub and carries a PGP signature. Commit `e231b61` of pull request #11 was
also reported as verified.

At 2026-12-14T15:11:53Z, with `main` at
`98020e99f7a9bd6a14b244469c860d4c702b2e5f`, the [commits API] listed 21
commits on `main` and reported every one as verified with reason `valid`:

| Commit | Change | Parents | Signature |
| --- | --- | --- | --- |
| `074e69a` | Initial commit | None | PGP signature by GitHub |
| `e231b61` | First governance commit of pull request #11 | `074e69a` | SSH signature by the author |
| `7cb9a0c` | Second governance commit of pull request #11 | `e231b61` | SSH signature by the author |
| `72e1cb0` | Regular merge of pull request #11 | `074e69a`, `7cb9a0c` | PGP signature by GitHub |
| `7420a86` | Documentation and licensing commit of pull request #12 | `72e1cb0` | SSH signature by the author |
| `22c351a` | Regular merge of pull request #12 | `72e1cb0`, `7420a86` | PGP signature by GitHub |
| `7ea87c4` | First file conventions commit of pull request #13 | `22c351a` | SSH signature by the author |
| `b5daca0` | Second file conventions commit of pull request #13 | `7ea87c4` | SSH signature by the author |
| `c12222c` | Regular merge of pull request #13 | `22c351a`, `b5daca0` | PGP signature by GitHub |
| `ab76ae6` | Contributor tools commit of pull request #14 | `c12222c` | SSH signature by the author |
| `65ce7b7` | Regular merge of pull request #14 | `c12222c`, `ab76ae6` | PGP signature by GitHub |
| `856cdb5` | Hosted checks commit of pull request #15 | `65ce7b7` | SSH signature by the author |
| `00db2a7` | Regular merge of pull request #15 | `65ce7b7`, `856cdb5` | PGP signature by GitHub |
| `b989f84` | Hosted check record commit of pull request #16 | `00db2a7` | SSH signature by the author |
| `7fd5707` | Regular merge of pull request #16 | `00db2a7`, `b989f84` | PGP signature by GitHub |
| `40585f6` | Dependabot commit of pull request #17 | `7fd5707` | SSH signature by the author |
| `0a4b864` | Regular merge of pull request #17 | `7fd5707`, `40585f6` | PGP signature by GitHub |
| `3cb3ee4` | Security audit record commit of pull request #18 | `0a4b864` | SSH signature by the author |
| `04a6120` | Regular merge of pull request #18, the first under the ruleset | `0a4b864`, `3cb3ee4` | PGP signature by GitHub |
| `7091e59` | Ruleset record commit of pull request #19 | `04a6120` | SSH signature by the author |
| `98020e9` | Regular merge of pull request #19 | `04a6120`, `7091e59` | PGP signature by GitHub |

Every pull request was merged with a regular merge commit whose first
parent is the previous `main` and whose second parent is the head of the
branch, so the history of each branch is preserved. No commit reached
`main` outside a pull request after the initial commit.

## Actions and dependency security

The Actions settings rest on maintainer screenshots taken on 2026-12-14.
The dependency and code security settings rest on the security audit in #8:
the maintainer's screenshots of **Settings > Advanced Security**, the
dependency graph, the Dependabot version update jobs, and the Dependabot
and secret scanning alert pages of this repository, taken on 2026-12-14 and
summarized in #8. Public API evidence from the same day is linked in the
rows.

| Control | Setting | Evidence |
| --- | --- | --- |
| Workflows | `Quality` and `Workflow analyzers`, added in #7 and described in [continuous integration](ci.md) | The [workflows] API listed none on 2026-12-14 before #7, and listed `Quality` and `Workflow analyzers` as active after it, next to GitHub's dynamic `Dependency Graph` and `CodeQL` workflows. See [hosted checks](#hosted-checks) |
| Allowed actions | Actions from OpenTLV and selected external actions only; no blanket allowance for actions created by GitHub or by Marketplace verified creators | Maintainer screenshots on 2026-12-14. The individual entries of the external action allowlist were not inspected |
| Action pinning | Full-length commit SHA required for every action | Maintainer screenshots on 2026-12-14 |
| Default `GITHUB_TOKEN` permissions | Read-only | Maintainer screenshots on 2026-12-14 |
| GitHub Actions creating or approving pull requests | Not allowed | Maintainer screenshots on 2026-12-14 |
| Fork pull request workflows | Approval required for all external contributors | Changed by the maintainer on 2026-12-14. That the setting persisted after saving has not been confirmed |
| Dependency graph | Enabled | Audit screenshot. The graph listed 43 entries: the 39 pip packages pinned in the three `requirements-*.txt` files, and four GitHub Actions references, `actions/checkout` and `actions/setup-python` in each workflow, pinned to full commit SHAs. The [dependency graph SBOM] for `main` listed the same 39 pip packages and two actions, so the graph covers every manifest in the repository. See [dependency graph updates](#dependency-graph-updates) |
| Automatic dependency submission | Disabled | Audit screenshot. The requirements files and workflows are static manifests, so the dependency graph needs no submission |
| Dependabot alerts | Enabled, with an auto-triage rule | Audit screenshot. The alert page showed 0 alerts. The contents of the auto-triage rule were not inspected |
| Dependabot security updates | Enabled; grouped security updates disabled | Audit screenshot |
| Dependabot malware alerts | Disabled | Audit screenshot |
| Dependabot version updates | Monthly for GitHub Actions and pip only; see [Dependabot updates](development.md#dependabot-updates) | Configured in `.github/dependabot.yml` by pull request #17, which covers every manifest in the repository. After its merge `0a4b864`, the Dependabot tab showed both update jobs, and the [GitHub Actions update run] and [pip update run] succeeded without opening a pull request, because every pin was current |
| Secret scanning and push protection | Enabled through Secret Protection | Audit screenshot. The secret scanning alert page showed 0 alerts. Push protection has not been tested with a blocked push |
| Private vulnerability reporting | Enabled | Enabled by the maintainer on 2026-12-14; the [private vulnerability reporting] API returned `enabled: true` the same day. Opening the reporting form as a signed-in non-maintainer remains unverified |
| CodeQL code scanning | Default setup for GitHub Actions | Enabled by the maintainer on 2026-12-14 before the audit recorded it; the maintainer approved that activation retroactively in #8. Confirmed by the audit screenshot. The [CodeQL setup run] on `7fd5707` ran `Analyze (actions)` as its only analysis job. The [CodeQL run on pull request #17] and the [CodeQL run on main] for its merge `0a4b864` also succeeded, and the head of pull request #17 reported a `CodeQL` check from the `github-advanced-security` app (ID 57789). GitHub Actions workflows are the only code that CodeQL supports in this repository. No CodeQL workflow file exists, so no analysis is duplicated |

The alert counts are point-in-time observations. They do not show that no
vulnerable dependency or exposed secret exists.

Changes made after the screenshots were taken were not verified. Most of
these settings require authenticated access to inspect. Follow the
[secret protection procedure], the [private reporting routes], and the
[adoption guide] when checking them. Change a setting only with maintainer
approval, and record the date and the result here. The unauthenticated
[repository API] omits `security_and_analysis`, and the code scanning and
Dependabot settings APIs require authentication. A missing API property
does not show that a feature is disabled.

CodeQL is not a required status check, and the [`main` ruleset](#ruleset)
does not require it at this stage. When the repository gains code in another
language, confirm that default setup analyzes it.

The audit left these items unverified:

- The contents of the Dependabot auto-triage rule.
- Whether CodeQL default setup adds new languages automatically.
- A push blocked by push protection.

### Hosted checks

The two workflows added in #7 each have one job, whose name is its check
name. On 2026-12-14, the [check runs of the pull request head] and the
[check runs of the merge commit] reported both checks with these names, from
the GitHub Actions app:

| Workflow | Check name | Source app | App ID |
| --- | --- | --- | --- |
| `Quality` | `quality` | `github-actions` | 15368 |
| `Workflow analyzers` | `workflow-analyzers` | `github-actions` | 15368 |

The [`main` ruleset](#ruleset) requires these names from this source.

| Event | Commit | `quality` | `workflow-analyzers` |
| --- | --- | --- | --- |
| `pull_request`, pull request #15 | `856cdb5` | Passed, [run 49302456169] | Passed, [run 49302456199] |
| `push` to `main` | `00db2a7`, the merge of #15 | Passed, [run 49302702351] | Passed, [run 49302702370] |

The push run of `workflow-analyzers` also ran the online zizmor audits with
the read-only token. Both workflows use only `actions/checkout` and
`actions/setup-python`, so the passing runs also show that the allowed
actions policy permits those two pinned actions.

The merge commit also has an `update-pip-graph` check from GitHub's
Dependabot dependency graph update ([run 49302726147]), a dynamic workflow
that GitHub manages, not a workflow file of this repository. It is not a
required check.

### Dependency graph updates

The `Dependency Graph` dynamic workflow resolves the pip requirements files
for the dependency graph. On 2026-12-14 it ran for the merges of pull
requests #14 and #15, which changed requirements files, and not for the
documentation-only merge of #16; see [run 49302726147]. It ran before
`.github/dependabot.yml` existed, so it belongs to the dependency graph, not
to Dependabot version updates, and it opens no pull requests. Automatic
dependency submission stays disabled, because the requirements files and
workflows are static manifests that need no build to resolve.

## Releases

The [release process](releasing.md) publishes signed, immutable `v*` tags
of commits on `main`, with verified release assets, through the Release
workflow only. Publication needs the
[publisher settings](releasing.md#publisher-settings). Each is a settings
or credentials change that a maintainer approves separately before it is
made, and records here with its date and evidence.

On 2026-12-21, before any setting was configured, unauthenticated requests
to the [ruleset inventory including organization rules], the
[deployment environments], the [tags], and the [releases] returned HTTP
200. The only ruleset was `main-protection`, and the repository had no
environment, tag, or release.

### Release implementation

The release infrastructure that lives in the repository was added in #42:

| Item | State |
| --- | --- |
| Full CI | `.github/workflows/full-ci.yml` runs `quality`, `workflow-analyzers` with the online audits, `fixed-e2e`, and `findings-workflow` for one exact revision; see [Full CI](ci.md#full-ci) |
| Release workflow | `.github/workflows/release.yml`, the only creator of release tags; see [release workflow](releasing.md#release-workflow) |
| Release assets | The source archive, the Fixed TLV evidence of the release's Full CI run, and `SHA256SUMS`, with build provenance attestations; see [release contents](releasing.md#release-contents) |
| Release tools | The changelog CLI and publisher of OpenTLV/.github at `63a5c506f72173c8e7aca02c5bd5596c59ad76d7`, and its ruleset files |

On 2026-12-21, a manual Full CI dispatch on `main` at
`e7513c922988a4caac06fbfee2c34cecb8831c19` passed all four component
jobs and the aggregate check. [Full CI run](https://github.com/OpenTLV/opentlv-testlab/actions/runs/50778593373).

### Publisher configuration

The following checks of the [publisher settings](releasing.md#publisher-settings)
took place on 2026-12-21.

| Setting | State |
| --- | --- |
| Release App | The `opentlv-release` installation lists TestLab among the selected repositories. The App has write access to Contents and Workflows and read access to Metadata. The maintainer supplied a dedicated TestLab App key. |
| `release` environment | The deployment policy lists only the literal branch `main`. GitHub lists variables `RELEASE_APP_CLIENT_ID` and `RELEASE_SIGNING_FINGERPRINT` and secrets `RELEASE_APP_PRIVATE_KEY` and `RELEASE_SIGNING_KEY`. |
| Signing identity | Marek Cingel approved fingerprint `70153AEFC370924A0A88AB9D0468153085D534C7` for TestLab releases. An isolated keyring containing only the [public key](release-signing-key.asc) verified a detached sample signature with that fingerprint. |
| Tag rulesets | [immutable-tags](https://github.com/OpenTLV/opentlv-testlab/rules/30109304) blocks updates and deletions of all tags with an empty bypass list. [create-release-tags](https://github.com/OpenTLV/opentlv-testlab/rules/30109315) restricts creation of `refs/tags/v*` to the release App (ID `5832221`). The API returned both rulesets as active with the reviewed configuration. |
| Main protection | All five effective rules for `main` matched their values before the tag rulesets were created. The `main-protection` bypass list was empty. |
| Actions and workflow token | The repository requires SHA pinning and its allowlist covers the action references in the release workflow, including the nested attestation action. The default token is read-only and cannot approve pull requests. |
| Immutable releases | The repository settings API reported this feature disabled. Tag immutability is enforced by the tag ruleset. |

### Release rehearsal

On 2026-12-21 the [publishing run](https://github.com/OpenTLV/opentlv-testlab/actions/runs/50780828435)
published [TestLab v0.1.0-rc.1](https://github.com/OpenTLV/opentlv-testlab/releases/tag/v0.1.0-rc.1)
from protected `main` on its first attempt. Full CI passed, the assets job
built the adapter from the source archive, and the release gate, attestation
and publication jobs all passed.

| Git object | ID |
| --- | --- |
| Annotated tag `v0.1.0-rc.1` | `4ac9fad4d4f7dccc2edddf2668da0a92423def5b` |
| Commit named directly by the tag | `59df5c542f0a8949bdd44c7827a65c1cc1c158fe` |
| Candidate tree | `638fdc5085e1025021184dd0f9f6bfca74c1277f` |

A fresh keyring containing only the TestLab public key from protected
`main` verified the tag signature with the approved fingerprint
`70153AEFC370924A0A88AB9D0468153085D534C7`. The published release notes
matched the notes generated from the candidate by the pinned changelog tool.

| Downloaded asset | SHA-256 |
| --- | --- |
| `opentlv-testlab-0.1.0-rc.1-source.tar.gz` | `c520d682d3ed7374974dede817dc002c7dd431c992d6cc078c08e7d9309c270e` |
| `opentlv-testlab-0.1.0-rc.1-fixed-e2e.tar.gz` | `15a20b0cadc5374867285ef87209bc962511093aeacc1f6e34950d5397f88ae6` |
| `SHA256SUMS` | `6d5dfda43112cec9aade69d6e6824b92138c7903a016730655f7cc4318d980d7` |

Both archives matched the downloaded checksums and passed the asset
verifier from the tagged commit. The Fixed E2E report recorded 282 checks
selected, judged and passed. Independent verification of both attestations
bound the archive digests to `.github/workflows/release.yml` at the
candidate commit on `refs/heads/main` and required GitHub-hosted runners.

The four dispatches below used `publish=false`. GitHub skipped
attestation and publication in every run.

| Workflow run | Observed result |
| --- | --- |
| [Release preview](https://github.com/OpenTLV/opentlv-testlab/actions/runs/50779564450) | The candidate, Full CI, assets and release gate jobs passed for `0.1.0-rc.1`. |
| [Stale candidate](https://github.com/OpenTLV/opentlv-testlab/actions/runs/50780150127) | The candidate check rejected `e7513c9` because the dispatch commit was `59df5c5`. |
| [Missing changelog version](https://github.com/OpenTLV/opentlv-testlab/actions/runs/50780164201) | The notes tool expected a dated section for `0.1.0` and found `0.1.0-rc.1`. |
| [Dispatch from a test branch](https://github.com/OpenTLV/opentlv-testlab/actions/runs/50780204126) | The branch check rejected a dispatch with the same commit and version as the successful preview. |

Issue #42 still tracks [rejected tag operations in a disposable repository](releasing.md#rejected-tag-operations).

## Licensing

The repository is distributed under the [MIT License](../LICENSE). Its
notice reads `Copyright (c) 2026 Marek Cingel`, the actual rights holder,
since #4 replaced the initial `Copyright (c) 2026 OpenTLV`. Every file
carries SPDX metadata that `reuse lint` checks, as described in
[licensing metadata](licensing.md). The repository contains no third-party
material.

## Development readiness

On 2026-12-14, with `main` at `98020e99f7a9bd6a14b244469c860d4c702b2e5f`,
the repository was verified as ready for feature-development pull requests.
This completes the repository bootstrap in #1. A feature-development pull
request can start from a clean checkout, run the pinned local checks, pass
the required hosted checks, and merge under the [ruleset](#ruleset) with
signed commits. The [known limitations](#known-limitations) below still
apply.

### Clean checkout

On 2026-12-14, a fresh clone of `main` at `98020e9` on Windows 10 with
CPython 3.11.9 followed the [development guide](development.md) in a new
virtual environment, activated in PowerShell:

| Step | Result |
| --- | --- |
| `python -m pip install --require-hashes --only-binary=:all: -r requirements-dev.txt` | Installed the hash-locked tools |
| `python -m pip check` | No broken requirements |
| `pre-commit run --all-files` | Every hook passed; `check-symlinks` reported no files to check |
| `git status --porcelain` before and after | Empty, so the checks changed no file |
| `git diff --check origin/main` | No output |

The hooks run the tools from the activated environment. Run without
activating it, every hook except `check-symlinks` failed because its
executable was not found, so activation is required, as the development
guide states.

Pull request #14 showed that representative invalid inputs fail the local
checks: each of 24 malformed inputs, in a fresh copy of the repository, was
rejected by the expected hook, and the unmodified copy passed. The hosted
`quality` job repeats the same checks on Ubuntu 24.04 with CPython 3.11, so
a clean checkout is covered on Windows locally and on Linux in CI. macOS
was not checked.

### Hosted check evidence

The required checks passed, from the GitHub Actions app (ID 15368), on the
head of the last pull request and on the resulting `main`:

| Commit | Event | `quality` | `workflow-analyzers` |
| --- | --- | --- | --- |
| `7091e59` | Pull request #19 | Passed, [run 49317785253] | Passed, [run 49317785377] |
| `98020e9` | Push to `main`, the merge of #19 | Passed, [run 49318039952] | Passed, [run 49318040104] |

Pull request #19 merged at 15:09:49 UTC while up to date with `main`,
because its base was `04a6120`. The [check runs of main at 98020e9] also
include `Analyze (actions)` from CodeQL default setup
([run 49318037672]), which passed and is not required. Earlier runs are
listed under [merge under the ruleset](#merge-under-the-ruleset) and
[hosted checks](#hosted-checks).

### Deferred release work

This is the state at the end of the bootstrap. For the current state, see
[releases](#releases).

On 2026-12-14, the API reported no [tags], no
[GitHub Releases][releases], and no [deployment environments], and the
[ruleset inventory including organization rules] contained only the
`main-protection` ruleset, so no tag ruleset exists. The bootstrap
provisioned no publication credentials or signing material.

The [release policy] requires the following before a first release. Each
item needs its own issue and maintainer approval before work starts.

| Item | Status | Waits for |
| --- | --- | --- |
| Full CI: the trusted workflow and the jobs that must succeed for a release | Not started | The runner, the implementation language, and the build system, because its jobs build and test TestLab |
| Release workflow, the only creator of release tags | Not started | Full CI and a defined release content |
| Signed immutable release tags, enforced by the immutable tags and release tag creation rulesets | Not configured | Nothing; follows the release policy |
| `release` environment limited to `main` | Not created | Nothing; follows the release policy |
| Publication identity: the organization release App installed on this repository, and a private key for this repository | Not provisioned by the bootstrap | Nothing; provision it only together with the release workflow |
| Signing identity: approved key fingerprint, owner, and verification material | Not recorded | Nothing; follows the release policy |
| Shared changelog CLI and publisher from OpenTLV/.github at a reviewed commit | Not integrated | The release workflow |
| First release | Not planned | All items above and a first implementation |

The tag rulesets, the environment, the publication identity, the signing
identity, and the shared release tooling do not depend on TestLab's design.
Full CI, the release workflow, and the release content do.

### Workspace integration

OpenTLV Workspace already manages TestLab as a checkout-only component
without a runtime contract, so it never runs anything from this repository.
[Workspace #108] added it to the repository inventory, the editor
workspace, and the integration manifest, pinned to the initial commit
`074e69a`. On 2026-12-14, the submodule migration in [Workspace #111] kept
that pin for `repos/opentlv-testlab` on its `develop` branch. Moving the pin
to a later TestLab commit, or adding a runtime contract once TestLab has an
implementation, is Workspace work in a Workspace pull request. This
repository needs no change for it.

### Design decisions outside the bootstrap

The following belong to dedicated design work, not to the bootstrap, and
none of them blocks feature-development pull requests that follow it:

- Runtime architecture and the runner that executes tests and benchmarks,
  with the format of its results.
- The adapter protocol that connects an implementation to TestLab.
- The TLV libraries and implementations that TestLab exercises, including
  the OpenTLV library.
- Execution plans and benchmark fixtures.
- The implementation language, the build system, and the test and benchmark
  frameworks.

The first implementation adds its own tooling, configuration, and hosted
jobs. A new required check needs a change to the `main` ruleset; see
[check names](ci.md#check-names).

### Known limitations

- The merge and Actions settings and the dependency and code security
  settings rest on dated maintainer screenshots; the unauthenticated API
  does not report them. See [actions and dependency security](#actions-and-dependency-security).
- No change has tested that the ruleset rejects anything; see
  [enforcement not tested](#enforcement-not-tested).
- The items that the security audit left unverified remain open; see
  [actions and dependency security](#actions-and-dependency-security).
- The `dependencies` label does not exist until Dependabot opens its first
  pull request or a maintainer creates it.
- The clean checkout was verified locally on Windows only; Linux is covered
  by CI, and macOS was not checked.
- The [release rehearsal](#release-rehearsal) records successful publication.
  The separate disposable-repository tag-rule checks remain pending.
- CI checks only repository hygiene, metadata, and workflows, because no
  implementation exists yet; see [limits](ci.md#limits).

[adoption guide]: https://github.com/OpenTLV/.github/blob/main/docs/adoption.md
[governance baseline]: https://github.com/OpenTLV/.github/blob/main/docs/governance.md
[secret protection procedure]: https://github.com/OpenTLV/.github/blob/main/docs/adoption.md#secret-scanning-and-push-protection
[private reporting routes]: https://github.com/OpenTLV/.github/blob/main/docs/adoption.md#private-reporting-routes-and-verification
[repository API]: https://api.github.com/repos/OpenTLV/opentlv-testlab
[community profile]: https://api.github.com/repos/OpenTLV/opentlv-testlab/community/profile
[repository labels]: https://github.com/OpenTLV/opentlv-testlab/labels
[ruleset inventory including organization rules]: https://api.github.com/repos/OpenTLV/opentlv-testlab/rulesets?includes_parents=true
[effective rules for main]: https://api.github.com/repos/OpenTLV/opentlv-testlab/rules/branches/main
[branch API]: https://api.github.com/repos/OpenTLV/opentlv-testlab/branches/main
[main ruleset]: https://api.github.com/repos/OpenTLV/opentlv-testlab/rulesets/29479260
[merge commit]: https://api.github.com/repos/OpenTLV/opentlv-testlab/commits/04a6120aeb35dbc3b2701ffde7e6c0d7bd338dc8
[check runs of the pull request #18 head]: https://api.github.com/repos/OpenTLV/opentlv-testlab/commits/3cb3ee497650e581aede4ce96d5f1c6c806f5ca1/check-runs
[check runs of the #18 merge commit]: https://api.github.com/repos/OpenTLV/opentlv-testlab/commits/04a6120aeb35dbc3b2701ffde7e6c0d7bd338dc8/check-runs
[run 49311762737]: https://github.com/OpenTLV/opentlv-testlab/actions/runs/49311762737
[run 49311761865]: https://github.com/OpenTLV/opentlv-testlab/actions/runs/49311761865
[run 49311972356]: https://github.com/OpenTLV/opentlv-testlab/actions/runs/49311972356
[run 49311972378]: https://github.com/OpenTLV/opentlv-testlab/actions/runs/49311972378
[commits API]: https://api.github.com/repos/OpenTLV/opentlv-testlab/commits?sha=main
[workflows]: https://api.github.com/repos/OpenTLV/opentlv-testlab/actions/workflows
[private vulnerability reporting]: https://api.github.com/repos/OpenTLV/opentlv-testlab/private-vulnerability-reporting
[dependency graph SBOM]: https://api.github.com/repos/OpenTLV/opentlv-testlab/dependency-graph/sbom
[CodeQL setup run]: https://github.com/OpenTLV/opentlv-testlab/actions/runs/49305292488
[CodeQL run on pull request #17]: https://github.com/OpenTLV/opentlv-testlab/actions/runs/49307146156
[CodeQL run on main]: https://github.com/OpenTLV/opentlv-testlab/actions/runs/49307489500
[GitHub Actions update run]: https://github.com/OpenTLV/opentlv-testlab/actions/runs/49307493561
[pip update run]: https://github.com/OpenTLV/opentlv-testlab/actions/runs/49307493614
[check runs of the pull request head]: https://api.github.com/repos/OpenTLV/opentlv-testlab/commits/856cdb5562ee06b42a15d1b8ce2832216bbe41d1/check-runs
[check runs of the merge commit]: https://api.github.com/repos/OpenTLV/opentlv-testlab/commits/00db2a755d7407e9fe989355023ccd86973f7e46/check-runs
[run 49302456169]: https://github.com/OpenTLV/opentlv-testlab/actions/runs/49302456169
[run 49302456199]: https://github.com/OpenTLV/opentlv-testlab/actions/runs/49302456199
[run 49302702351]: https://github.com/OpenTLV/opentlv-testlab/actions/runs/49302702351
[run 49302702370]: https://github.com/OpenTLV/opentlv-testlab/actions/runs/49302702370
[run 49302726147]: https://github.com/OpenTLV/opentlv-testlab/actions/runs/49302726147
[run 49317785253]: https://github.com/OpenTLV/opentlv-testlab/actions/runs/49317785253
[run 49317785377]: https://github.com/OpenTLV/opentlv-testlab/actions/runs/49317785377
[run 49318039952]: https://github.com/OpenTLV/opentlv-testlab/actions/runs/49318039952
[run 49318040104]: https://github.com/OpenTLV/opentlv-testlab/actions/runs/49318040104
[run 49318037672]: https://github.com/OpenTLV/opentlv-testlab/actions/runs/49318037672
[check runs of main at 98020e9]: https://api.github.com/repos/OpenTLV/opentlv-testlab/commits/98020e99f7a9bd6a14b244469c860d4c702b2e5f/check-runs
[tags]: https://api.github.com/repos/OpenTLV/opentlv-testlab/tags
[releases]: https://api.github.com/repos/OpenTLV/opentlv-testlab/releases
[deployment environments]: https://api.github.com/repos/OpenTLV/opentlv-testlab/environments
[release policy]: https://github.com/OpenTLV/.github/blob/main/docs/releases.md
[Workspace #108]: https://github.com/OpenTLV/opentlv-workspace/issues/108
[Workspace #111]: https://github.com/OpenTLV/opentlv-workspace/issues/111
