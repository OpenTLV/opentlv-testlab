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

On 2026-12-14, the [ruleset inventory including organization rules] and the
[effective rules for main] were empty, and the [branch API] reported `main`
as unprotected. The maintainer screenshots showed no classic branch
protection either.

The `main` ruleset is deferred to #9, after the [hosted checks](#hosted-checks)
from #7 have reported on a pull request. It follows the [governance baseline]:

- It targets only `refs/heads/main`, requires signed commits and a pull
  request, permits only merge commits, and blocks force pushes and branch
  deletion.
- The solo-maintainer configuration requires zero approving reviews and
  requires conversation resolution. Code Owner approval, last-push approval,
  and linear history are disabled. The bypass list is empty.
- The required status checks are the exact check names and source app IDs
  observed on a pull request, with the branch up to date with `main`.

Creating the ruleset needs separate maintainer approval. Until then, nothing
technically prevents a direct push to `main`.

### Commit signatures

On 2026-12-14, the [commits API] reported the initial commit `074e69a`, the
only commit on `main`, as verified with reason `valid`. It was committed by
GitHub and carries a PGP signature. Commit `e231b61` of pull request #11 was
also reported as verified.

## Actions and dependency security

| Control | Setting | Evidence |
| --- | --- | --- |
| Workflows | `Quality` and `Workflow analyzers`, added in #7 and described in [continuous integration](ci.md) | The [workflows] API listed none on 2026-12-14 before #7, and listed `Quality` and `Workflow analyzers` as active after it, next to GitHub's dynamic `Dependency Graph` workflow. See [hosted checks](#hosted-checks) |
| Allowed actions | Actions from OpenTLV and selected external actions only; no blanket allowance for actions created by GitHub or by Marketplace verified creators | Maintainer screenshots on 2026-12-14. The individual entries of the external action allowlist were not inspected |
| Action pinning | Full-length commit SHA required for every action | Maintainer screenshots on 2026-12-14 |
| Default `GITHUB_TOKEN` permissions | Read-only | Maintainer screenshots on 2026-12-14 |
| GitHub Actions creating or approving pull requests | Not allowed | Maintainer screenshots on 2026-12-14 |
| Fork pull request workflows | Approval required for all external contributors | Changed by the maintainer on 2026-12-14. That the setting persisted after saving has not been confirmed |
| Dependency graph | Enabled | Maintainer screenshots on 2026-12-14 |
| Automatic dependency submission | Disabled | Maintainer screenshots on 2026-12-14 |
| Dependabot alerts | Enabled | Maintainer screenshots on 2026-12-14 |
| Dependabot security updates | Enabled; grouped security updates disabled | Maintainer screenshots on 2026-12-14 |
| Dependabot malware alerts | Disabled | Maintainer screenshots on 2026-12-14 |
| Dependabot version updates | Not configured; scoped to the action pins and real manifests in #8 | No `.github/dependabot.yml` |
| Secret scanning and push protection | Enabled through Secret Protection | Maintainer screenshots on 2026-12-14 |
| Private vulnerability reporting | Enabled | Enabled by the maintainer on 2026-12-14; the [private vulnerability reporting] API returned `enabled: true` the same day. Opening the reporting form as a signed-in non-maintainer remains unverified |
| CodeQL code scanning | Not enabled | Deferred until the repository has code that CodeQL analyzes; see #8 |

Changes made after the screenshots were taken were not verified. Most of
these settings require authenticated access to inspect. Follow the
[secret protection procedure], the [private reporting routes], and the
[adoption guide] when checking them. Change a setting only with maintainer
approval, and record the date and the result here. Further security
verification belongs to #8.

### Hosted checks

The two workflows added in #7 each have one job, whose name is its check
name. On 2026-12-14, the [check runs of the pull request head] and the
[check runs of the merge commit] reported both checks with these names, from
the GitHub Actions app:

| Workflow | Check name | Source app | App ID |
| --- | --- | --- | --- |
| `Quality` | `quality` | `github-actions` | 15368 |
| `Workflow analyzers` | `workflow-analyzers` | `github-actions` | 15368 |

The `main` ruleset in #9 will require these names from this source.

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
required check. Its relation to the dependency settings above belongs to #8.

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
[commits API]: https://api.github.com/repos/OpenTLV/opentlv-testlab/commits?sha=main
[workflows]: https://api.github.com/repos/OpenTLV/opentlv-testlab/actions/workflows
[private vulnerability reporting]: https://api.github.com/repos/OpenTLV/opentlv-testlab/private-vulnerability-reporting
[check runs of the pull request head]: https://api.github.com/repos/OpenTLV/opentlv-testlab/commits/856cdb5562ee06b42a15d1b8ce2832216bbe41d1/check-runs
[check runs of the merge commit]: https://api.github.com/repos/OpenTLV/opentlv-testlab/commits/00db2a755d7407e9fe989355023ccd86973f7e46/check-runs
[run 49302456169]: https://github.com/OpenTLV/opentlv-testlab/actions/runs/49302456169
[run 49302456199]: https://github.com/OpenTLV/opentlv-testlab/actions/runs/49302456199
[run 49302702351]: https://github.com/OpenTLV/opentlv-testlab/actions/runs/49302702351
[run 49302702370]: https://github.com/OpenTLV/opentlv-testlab/actions/runs/49302702370
[run 49302726147]: https://github.com/OpenTLV/opentlv-testlab/actions/runs/49302726147
