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

After the merge of pull request #18, the [commits API] listed 19 commits on
`main`, from `074e69a` to `04a6120`, and reported every one as verified with
reason `valid`.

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

## Licensing

The repository is distributed under the [MIT License](../LICENSE). Its
notice reads `Copyright (c) 2026 Marek Cingel`, the actual rights holder,
since #4 replaced the initial `Copyright (c) 2026 OpenTLV`. Every file
carries SPDX metadata that `reuse lint` checks, as described in
[licensing metadata](licensing.md). The repository contains no third-party
material.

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
