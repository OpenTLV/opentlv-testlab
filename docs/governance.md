# Repository governance

This record describes how changes reach `main` in OpenTLV/opentlv-testlab
and which GitHub settings maintainers have verified. It applies the
organization [governance baseline] and [adoption guide]. Dated entries are
evidence from the stated day, not a guarantee of current settings.

Evidence is classified as in the [governance baseline]: **Confirmed** for a
returned API value, versioned file, or dated maintainer record;
**Not confirmed** where no enablement evidence exists yet; and
**Unavailable to inspect** where the source requires access that the
observer did not have. A missing value is not a disabled setting.

## Repository

On 2026-12-13, unauthenticated API requests for the repository's issues
succeeded, so the repository is public. On 2026-12-14, the remote reported
`main` as its default branch at commit `074e69a`, and a clone reported the
`sha1` object format.

## Community defaults

The repository inherits the organization's contribution, conduct, security,
and support policies, all five issue forms, and the pull request template.
At `074e69a` the tree contains only `LICENSE` and `README.md`, with no local
`.github` directory and no local community file, so nothing overrides the
inherited defaults. Adding a local community file or any local
`.github/ISSUE_TEMPLATE` content replaces the inherited default, so record
such a change here.

| Issue form | Default in this repository |
| --- | --- |
| Bug report | `bug` label |
| Feature request | `enhancement` label |
| Task | `Task` organization issue type |
| Chore | `chore` label |
| Epic | `Epic` organization issue type |

GitHub applies a default label only when the label exists in this
repository. On 2026-12-13, issue #1 carried `enhancement` and issue #3
carried `documentation`, so both labels exist. Issue #3 had the `Task`
organization issue type. The `bug` and `chore` labels, the `dependencies`
label that Dependabot applies, the `Epic` issue type, the issue chooser, and
the reporting links have not been inspected.

## Merging to main

Use a pull request with signed commits and resolve review conversations
before merging. Use a regular merge commit to preserve the branch history.

The intended `main` ruleset follows the [governance baseline]:

- It targets only `refs/heads/main`, requires signed commits and a pull
  request, permits only merge commits, and blocks force pushes and branch
  deletion.
- The solo-maintainer configuration requires zero approving reviews and
  requires conversation resolution. Code Owner approval, last-push approval,
  and linear history are disabled. The bypass list is empty.
- Required status checks are not configured because the repository has no
  workflows. When repository CI first reports on a pull request, verify the
  exact check names and source app IDs, then require the applicable checks
  and an up-to-date branch.

Issue #2 records that the repository had no listed rulesets and that
squash and rebase merges were enabled. The `main` ruleset is not yet active,
and no setting has been changed for this record. Creating the ruleset and
restricting merges to merge commits each need separate maintainer approval.

The initial commit `074e69a` on `main` was committed by GitHub and carries a
PGP signature header. A header alone does not show that GitHub verified the
signature; check its status through the commit verification API.

## Actions and dependency security

| Control | Intended setting | Status |
| --- | --- | --- |
| Allowed actions | Organization policy; actions pinned to full commit SHAs | Not confirmed |
| Default `GITHUB_TOKEN` | Read access; Actions cannot create or approve pull requests | Not confirmed |
| Fork workflows | Approval required for external contributors | Not confirmed |
| Workflows | None until the repository quality workflows are added | Confirmed: no workflow files at `074e69a` |
| Dependency graph | Enabled | Not confirmed |
| Dependabot alerts and security updates | Enabled | Not confirmed |
| Secret scanning and push protection | Enabled | Not confirmed |
| Private vulnerability reporting | Enabled | Not confirmed |
| CodeQL code scanning | Decide when the repository has code that CodeQL analyzes; use default setup without a workflow file | Not confirmed |

Most of these settings require authenticated access to inspect. Follow the
[secret protection procedure], the [private reporting routes], and the
[adoption guide] when checking them. Change a setting only with maintainer
approval, and record the date and the result here.

## Licensing

The repository is distributed under the [MIT License](../LICENSE). At
`074e69a` its notice reads `Copyright (c) 2026 OpenTLV`. The repository
contains no third-party material.

[adoption guide]: https://github.com/OpenTLV/.github/blob/main/docs/adoption.md
[governance baseline]: https://github.com/OpenTLV/.github/blob/main/docs/governance.md
[secret protection procedure]: https://github.com/OpenTLV/.github/blob/main/docs/adoption.md#secret-scanning-and-push-protection
[private reporting routes]: https://github.com/OpenTLV/.github/blob/main/docs/adoption.md#private-reporting-routes-and-verification
