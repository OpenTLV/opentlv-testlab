<!--
SPDX-FileCopyrightText: 2026 Marek Cingel
SPDX-License-Identifier: MIT
-->

# Releasing OpenTLV TestLab

This document describes what a TestLab release contains, how the Release
workflow validates and publishes it, which settings publication needs, and
how maintainers and consumers verify a release. It applies the organization
[release policy] to OpenTLV/opentlv-testlab. Where this document is silent,
the release policy applies.

## Release contents

A TestLab release is the signed, annotated Git tag `v<version>` of one
commit on protected `main`, the GitHub Release titled
`OpenTLV TestLab <version>` for that tag, and three release assets:

| Asset | Contents |
| --- | --- |
| `opentlv-testlab-<version>-source.tar.gz` | The complete tree of the tagged commit under the root `opentlv-testlab-<version>/`: the adapter source, the CMake build, the dependency pins in `pins.json`, the known-defect declarations in `known-defects.json`, the findings registry and its tools, the workflows, and the documentation |
| `opentlv-testlab-<version>-fixed-e2e.tar.gz` | The Fixed TLV conformance evidence of the release's own Full CI run, under the root `opentlv-testlab-<version>-fixed-e2e/` |
| `SHA256SUMS` | The SHA-256 digests of both archives in `sha256sum` format |

The evidence archive contains the files that the
[`fixed-e2e` job](ci.md#fixed-tlv-conformance) retained for the candidate,
unchanged and in this order:

| File | Contents |
| --- | --- |
| `pins.json`, `known-defects.json` | The pins and declarations of the candidate, byte for byte |
| `provenance.txt` | The candidate SHA, the run attempt URL, the CMake and compiler versions, and the Probe and Corpus checkouts |
| `probe-exit.txt` | The exit status of the Probe run, `0` for a release |
| `fixed-report.json` | The original Probe report, with every check, observation, verdict, and disposition |
| `fixed-selection.tsv` | The check IDs, definition digests, and lifecycle states of the pinned selection |

Each archive has a GitHub build provenance attestation, signed through
Sigstore, that binds its digest to this repository, the `release.yml`
workflow on `refs/heads/main`, the candidate commit, and the run. The
**Source code** archives that GitHub adds to every Release are generated
on request and are not release assets.

A release distributes no native binary. The adapter links the pinned
OpenTLV source archive, and its bytes depend on the compiler and platform
that build it, so consumers build it from the source archive or the tag
with the [clean-checkout build](dependencies.md#build-from-a-clean-checkout).
The evidence archive records the toolchain that produced the released
evidence. The findings workflow evidence is synthetic, so it stays in the
Full CI run and is not a release asset.

The release version is the full [SemVer 2.0.0] version of the first dated
`CHANGELOG.md` section, without the `v`. The Release body is that section,
prepared by the organization changelog CLI. The release version is
independent of the OpenTLV, Probe, and Corpus versions in `pins.json`, and
of the adapter version that the handshake reports.

## Release assets

`scripts/release_assets.py` packages and checks the assets. It uses the
Python standard library and Git only.

| Command | Effect |
| --- | --- |
| `build` | Packages both archives and `SHA256SUMS` twice, in separate directories, from a Git checkout that contains the candidate and from the downloaded `fixed-e2e` artifact. Fails unless both builds are byte-identical, then verifies the result |
| `verify` | Checks a directory that holds exactly the three assets against the candidate. Prints each digest |
| `attach` | Verifies the assets, uploads the missing ones to the published Release `v<version>`, and reads the Release back |

`verify` fails unless all of the following hold:

- The version is a SemVer 2.0.0 version without `v` and the candidate a
  full lowercase commit SHA of the checkout.
- `SHA256SUMS` lists exactly the two archives, one line each, in name
  order, and each digest matches.
- The source archive was built from the candidate, as the commit ID in its
  PAX header records, and holds exactly the candidate's files under its
  root, with the same contents and executable bits as the Git tree.
- The evidence archive holds exactly the six evidence files under its
  root. `pins.json` and `known-defects.json` equal the candidate's files,
  `provenance.txt` names the candidate and the pinned Probe and Corpus
  checkouts, the Probe run exited 0 with CI result `success`, and the
  report names one implementation: the pinned OpenTLV build, tested
  through `opentlv-adapter` at the candidate revision, with a selected
  count equal to the recorded selection and at least one judged check.

The check does not evaluate any result again. The `fixed-e2e` job has
already validated the report against the pinned Probe schema with the
[evidence check](../tests/fixed_evidence.py), and Probe supplies every
verdict.

`attach` stops on a Release asset with another name, a digest that differs
from the verified file, or an incomplete upload. A retry uploads only the
missing assets.

`git archive` supplies the tree order, file modes, commit time, and commit
ID. The tool ignores local Git attribute files and line ending settings,
writes gzip streams at time zero without a file name, and writes the
evidence archive in USTAR format with the commit time, mode `0644`, and
no owner. The same candidate, version, and evidence give the same bytes at
any path and on any platform with the same Git archive output and zlib.
[#42] built identical assets on Windows with Python 3.11 and Git for
Windows and on Ubuntu with Python 3.14 and Git 2.53.

To package and check the assets locally, download the `fixed-e2e` artifact
of a Full CI run into an empty directory and run from a clean checkout of
its candidate:

```sh
python -B scripts/release_assets.py build --dir build/release/assets \
  --sha "$(git rev-parse HEAD)" --version "${version:?Set the version}" --evidence build/release/fixed-e2e
```

## Release workflow

`.github/workflows/release.yml` runs only on a manual dispatch:

| Input | Value |
| --- | --- |
| `candidate-sha` | The full, lowercase SHA of the reviewed candidate. It must be the tip of `main` when the workflow is dispatched |
| `version` | The version of the first dated changelog section, such as `0.1.0-rc.1` |
| `publish` | Off by default. When off, the workflow validates the candidate and builds the assets, and stops before attestation and publication |

| Order | Job | Runs | Fails or is skipped when |
| --- | --- | --- | --- |
| 1 | `candidate` | Requires a dispatch on protected `main` of the candidate, records its tree, and prepares the release notes with the [pinned release tools](#update-the-release-tools) | The run is not a dispatch on `refs/heads/main`, `main` is not protected, `candidate-sha` is not the full dispatch commit, or the changelog has no valid section for `version` |
| 2 | `full-ci` | [Full CI](ci.md#full-ci) for the same commit: `quality`, `workflow-analyzers` with the online audits, `fixed-e2e`, `findings-workflow`, and the `full-ci` aggregate | Any check fails. Skipped when `candidate` fails |
| 3 | `assets` | Downloads the `fixed-e2e` evidence of this Full CI run, [builds and verifies the assets](#release-assets), builds the adapter from the extracted source archive alone, and retains the assets as the Actions artifact `release-assets-<run ID>-<attempt>` | The evidence or an asset fails a check, two builds differ, or the source archive does not build. Skipped when `candidate` or `full-ci` fails |
| 4 | `release-gate` | After any result of the jobs above, unless the run is cancelled. Writes the release evidence to the run summary | `candidate`, `full-ci`, or `assets` did not succeed, or Full CI did not return the candidate SHA |
| 5 | `attest` | Only with `publish`, on protected `main`, after the release gate passed. Verifies the retained assets again and attests the build provenance of both archives | Skipped unless every condition holds. Fails when the assets differ or the attestation fails |
| 6 | `publish` | Only after `attest` succeeded. Enters the `release` environment, verifies the assets again, rebuilds the notes from the same commit and tool pin, runs the organization publisher, and attaches the assets | Skipped unless every condition holds. Fails when the publisher or the upload stops |

Every job that reads the repository checks out the commit of the run
with no credentials and fails when the checkout differs from the
candidate. The workflow token is read-only. Only `attest` can request an OIDC token, to
sign the provenance, and write attestations. Only `publish` uses the
`release` environment, so only it can read the App key and the signing
key. It runs in the single `release-publication` concurrency group across
versions without cancelling a publication in progress.

The publisher, `scripts/publish_release.py` of OpenTLV/.github, creates
the signed tag on the candidate, verifies its signature against
`RELEASE_SIGNING_FINGERPRINT`, its name, and its direct commit target,
pushes only that tag without force, and creates the Release with
`--verify-tag`, marked as a prerelease exactly when the version has a
prerelease part. The `attach` command then adds the assets. A retry reuses
a matching tag and Release and stops on any conflict, as the
[retry rules] describe.

The release evidence in the run summary records the repository, version,
tag, candidate SHA, candidate tree, ref, run URL and attempt, the job
results, the evidence and asset artifact names, and the `publish` input.
The `assets` job records the asset digests.

## Publisher settings

Publication needs these settings. Each is a change to repository or
organization settings, so a maintainer approves it separately, applies it
as the release policy describes, and records it in the
[governance record](governance.md#releases). Until all of them are
configured, `attest` or `publish` fails before it can create a tag or
Release. GitHub creates a missing environment without protection rules
when a job first refers to it, so create and restrict `release` before the
first dispatch with `publish` on.

| Setting | Value |
| --- | --- |
| Release App | The organization release App `opentlv-release` installed on this repository, with its own App private key, and on no branch bypass list |
| `release` environment | Deployment limited to the single **Branch** rule `main`, with no tag rules. Variables `RELEASE_APP_CLIENT_ID` and `RELEASE_SIGNING_FINGERPRINT`; secrets `RELEASE_APP_PRIVATE_KEY` and `RELEASE_SIGNING_KEY` |
| Signing identity | A dedicated signing key for this repository. Its approved fingerprint, owner, approval date, and public key are retained independently of the tags it verifies, in [signing key](#signing-key) |
| Tag rulesets | `immutable-tags`: updates and deletions of all tags restricted, empty bypass list. `create-release-tags`: creation of `refs/tags/v*` restricted, only the release App as an **Always allow** bypass actor |
| `main-protection` | Unchanged. The release App stays off its bypass list |
| Allowed actions | `actions/download-artifact` at `9000827ccba6bdab643e8b6fd33ac0654aef8333` (v8.0.2), `actions/attest-build-provenance` at `4d101475d8b20a2381f78447822ac1eab6504dd8` (v4.2.2), the `actions/attest` commit `508db95dd578ae2727ebd6217d5ba78e4fbda05d` (v4.2.1) that it pins, and `actions/create-github-app-token` at `f418cff399f7aef4c2f0ad47e25ca7a6abbdd6fc` (v3.4.0) |
| Immutable releases | Disabled, because the assets are attached after the Release is created. The tag rulesets keep the tags immutable |
| Default token | Remains read-only |

The ruleset payloads are the reviewed files of OpenTLV/.github at the
release tools pin. Both are ready to import: the creation ruleset already
names `opentlv-release` by its App ID. Inspect the existing rulesets first,
create each missing ruleset once, and read both back, as in
[enforce and verify immutable tags]:

```sh
set -e
tools=63a5c506f72173c8e7aca02c5bd5596c59ad76d7
endpoint=repos/OpenTLV/opentlv-testlab/rulesets
mkdir -p build/release
for f in immutable-tags.json create-release-tags.json; do
  curl -fsSL "https://raw.githubusercontent.com/OpenTLV/.github/$tools/.github/rulesets/$f" -o "build/release/$f"
done
gh api --paginate "$endpoint?includes_parents=true&per_page=100" --jq '.[] | [.id,.source,.target,.name] | @tsv'
gh api --method POST "$endpoint" --input build/release/immutable-tags.json --jq .id
gh api --method POST "$endpoint" --input build/release/create-release-tags.json --jq .id
```

Then read each new ruleset with an account that can inspect bypass
actors, and the effective rules for `main`, which must still come only
from `main-protection`:

```sh
for id in "${IMMUTABLE_RULESET_ID:?Set the ID}" "${CREATION_RULESET_ID:?Set the ID}"; do
  gh api "$endpoint/$id" --jq '{name,target,enforcement,conditions,rules,bypass_actors}'
done
gh api repos/OpenTLV/opentlv-testlab/rules/branches/main --jq '.[] | [.type,.ruleset_id] | @tsv'
```

Generate the signing key on a trusted workstation and store the
environment variables and secrets with the commands of the
[publisher setup]. Never paste a secret value into an issue, a pull
request, or a log.

## Rehearse a release

### Without publishing

A dispatch with `publish` off runs every check of a release and builds the
assets without credentials, and creates no attestation, tag, or Release.
Use it to test the release guard safely on `main`:

| Dispatch | Expected result |
| --- | --- |
| A reviewed tip of `main` with a version that the changelog has a dated section for | `candidate`, Full CI, `assets`, and `release-gate` succeed and record the evidence; `attest` and `publish` are skipped |
| The same with a `candidate-sha` that is not the tip of `main` | `candidate` fails, Full CI and `assets` are skipped, `release-gate` fails, `attest` and `publish` are skipped |
| A version without a dated changelog section, such as any version before the first release is prepared | `candidate` fails at the release notes, and the rest as above |
| On a branch other than `main` | `candidate` fails, and the rest as above |

```sh
repo=OpenTLV/opentlv-testlab
gh workflow run release.yml --repo "$repo" --ref main \
  -f candidate-sha="${candidate:?Set the reviewed commit}" -f version="${version:?Set the version}" -f publish=false
gh run list --repo "$repo" --workflow release.yml --branch main --event workflow_dispatch --commit "$candidate"
```

A rehearsal without publishing does not exercise the attestation, the App
token, the signature, the tag rulesets, or the Release.

### Prerelease

Before the first stable version, publish a prerelease such as
`0.1.0-rc.1` with the [release procedure](#publish-a-release) and
[verify it](#verify-a-release). The prerelease exercises the whole
positive path: the attestation, the App token, the signed tag, the tag
creation bypass, the Release, and the assets. Its tag is permanent, as
every release tag is.

### Rejected tag operations

The governance baseline allows rejection tests only on authorized
disposable refs or in a sandbox repository, never on this repository's
release tags. Run them in a disposable repository with a separate test App,
test signing key, and `release` environment, the immutable tags ruleset
unchanged, and a copy of the creation ruleset with the test App's ID, as
[test in a disposable repository] describes. Record the repository, run
IDs, actor identities, and remote tag object IDs of each exercise.

## Publish a release

1. Confirm the [publisher settings](#publisher-settings) and their record
   in the governance record.
2. Prepare the changelog in a pull request: move the pending entries into
   `## [<version>] - YYYY-MM-DD`, leave `Unreleased` empty, and update the
   link definitions, as the [contribution guidelines] describe. Publish a
   prerelease before the first stable version.
3. After the pull request is merged, check out the merge commit, confirm
   that it is still the tip of `main`, and review the notes that the pinned
   CLI prepares:

   ```sh
   set -euo pipefail
   repo=OpenTLV/opentlv-testlab
   tools=63a5c506f72173c8e7aca02c5bd5596c59ad76d7
   git fetch origin main
   test "$(git rev-parse origin/main)" = "${candidate:?Set the reviewed merge commit}"
   test -z "$(git status --porcelain)"
   git switch --detach "$candidate"
   mkdir -p build/release
   curl -fsSL "https://raw.githubusercontent.com/OpenTLV/.github/$tools/scripts/release_notes.py" \
     -o build/release/release_notes.py
   GITHUB_REPOSITORY="$repo" python -B build/release/release_notes.py \
     --changelog CHANGELOG.md --version "${version:?Set the version}" --output build/release/notes.md
   cat build/release/notes.md
   ```

4. Dispatch the approved candidate with `publish` on, and follow the run:

   ```sh
   gh workflow run release.yml --repo "$repo" --ref main \
     -f candidate-sha="$candidate" -f version="$version" -f publish=true
   gh run watch "${run_id:?Set the run ID}" --repo "$repo" --exit-status
   ```

5. [Verify the release](#verify-a-release) and record the run, the
   candidate SHA and tree, the tag object ID, the asset digests, and the
   verification results in the release issue. Complete the milestone as
   the release policy describes.

If `main` advanced between review and dispatch, `candidate` fails; review
the new tip instead. Never create, move, or delete a release tag by hand,
and never upload, replace, or delete a release asset by hand.

### Retry and recovery

To retry an interrupted publication, use **Re-run failed jobs** on the
original run within 30 days. The re-run keeps the version, the candidate,
the workflow files of the original commit, and the successful jobs with
their artifacts, as the [retry rules] describe. `attest` records a new
attestation for the same digests, `publish` reuses a matching tag and
Release, and `attach` uploads only the missing assets.

The tag rulesets make these states permanent, and no workflow repairs
them:

- A pushed tag cannot be moved or deleted, even by an administrator,
  because the immutable tags ruleset has no bypass. A tag on a wrong
  commit stays, and the fix is a new version.
- A Release asset with a different digest, an unexpected asset, or an
  incomplete upload stops `attach` for maintainer review, and the existing
  publication is preserved, as the [retry rules] require.
- An attestation cannot be withdrawn. It binds a digest to the run that
  produced it, so an attestation of an unpublished candidate names no
  release.
- After 30 days a run can no longer be re-run. A new dispatch of the same
  version requires its candidate to be the tip of `main` and builds and
  attests new assets; otherwise, publish a new version.

## Signing key

| TestLab release signing key | Value |
| --- | --- |
| Public key | [Download the Ed25519 public key](release-signing-key.asc) |
| Fingerprint | `70153AEFC370924A0A88AB9D0468153085D534C7` |
| Owner | Marek Cingel |
| Created and approved | 2026-12-21 |
| Expires | 2027-12-21 |

Use the fingerprint from protected `main` when verifying a release tag.
The [publisher configuration](governance.md#publisher-configuration)
records how the test signature was verified. When rotating the key, retain
the earlier fingerprints and validity periods here for verifying older tags.

## Verify a release

Run these commands in Bash from a clean checkout, with Git, GnuPG, Python,
`sha256sum`, jq, and an authenticated GitHub CLI. Set `version` and
`candidate` from the release record, `public_key` to a copy of the
[public key](#signing-key) taken from protected `main`, and `fingerprint`
to the approved signing fingerprint.

Check the signed tag:

```sh
set -euo pipefail
repo=OpenTLV/opentlv-testlab
tag="v${version:?Set the version}"
ref="refs/tags/$tag"
mkdir -p build/release
git fetch --no-tags "https://github.com/$repo.git" "+$ref:$ref"
test "$(git cat-file -t "$ref")" = tag
test "$(git cat-file tag "$ref" | sed -n '1,3p')" = \
  "$(printf 'object %s\ntype commit\ntag %s\n' "${candidate:?Set the candidate SHA}" "$tag")"
(
  export GNUPGHOME="$(mktemp -d "$PWD/build/release/gpg.XXXXXX")"
  export MSYS2_ENV_CONV_EXCL=GNUPGHOME
  gpg --import "${public_key:?Set the approved public key}"
  git -c gpg.format=openpgp -c gpg.program=gpg verify-tag --raw "$ref" 2>&1 |
    tee build/release/tag-signature.txt
  grep -F "[GNUPG:] VALIDSIG ${fingerprint:?Set the approved fingerprint} " build/release/tag-signature.txt
)
```

Download the assets into an empty directory and check them against the
tagged commit with the asset tool of that commit:

```sh
rm -rf build/release/assets
gh release download "$tag" --repo "$repo" --dir build/release/assets
(cd build/release/assets && sha256sum --check --strict SHA256SUMS)
git switch --detach "$ref"
python -B scripts/release_assets.py verify --dir build/release/assets --sha "$candidate" --version "$version"
```

Check the provenance of both archives:

```sh
for asset in build/release/assets/*.tar.gz; do
  gh attestation verify "$asset" --repo "$repo" \
    --signer-workflow "$repo/.github/workflows/release.yml" \
    --source-ref refs/heads/main --source-digest "$candidate" --deny-self-hosted-runners
done
```

Compare the Release with the notes that the release tools pinned in the
tagged `release.yml` prepare from the tagged changelog:

```sh
tools=$(sed -n 's/^ *ref: \([0-9a-f]\{40\}\)$/\1/p' .github/workflows/release.yml | sort -u)
test "$(printf '%s\n' "$tools" | wc -l)" = 1
curl -fsSL "https://raw.githubusercontent.com/OpenTLV/.github/$tools/scripts/release_notes.py" \
  -o build/release/release_notes.py
GITHUB_REPOSITORY="$repo" python -B build/release/release_notes.py \
  --changelog CHANGELOG.md --version "$version" --output build/release/expected-notes.md
gh api "repos/$repo/releases/tags/$tag" > build/release/release.json
case "${version%%+*}" in *-*) prerelease=true ;; *) prerelease=false ;; esac
jq -e --arg tag "$tag" --arg version "$version" --arg title "OpenTLV TestLab $version" \
  --argjson prerelease "$prerelease" --rawfile notes build/release/expected-notes.md '
  .tag_name == $tag and .name == $title and .draft == false and .prerelease == $prerelease
  and .body == $notes and ([.assets[] | select(.state == "uploaded") | .name] | sort) == ([
    "SHA256SUMS", "opentlv-testlab-\($version)-fixed-e2e.tar.gz", "opentlv-testlab-\($version)-source.tar.gz"
  ] | sort)
' build/release/release.json
```

Finally, check the publishing run record. Its workflow is
`.github/workflows/release.yml`, its event `workflow_dispatch`, its branch
`main`, and its head SHA the candidate, and every job of the recorded
attempt succeeded. A run without successful `release-gate`, `attest`, and
`publish` jobs does not qualify a release. Retain the run record with the
release evidence, because GitHub deletes run logs and artifacts after the
retention period.

```sh
gh run view "${run_id:?Set the run ID}" --repo "$repo" \
  --json url,attempt,event,headBranch,headSha,workflowName,conclusion,jobs
```

### Reproduce the evidence

The evidence archive is the record of one run. To reproduce it, check out
the tag and follow the [Fixed TLV execution](fixed-execution.md) with the
pinned Probe and Corpus. A checkout of the tag gives the adapter its
revision; a build from the extracted source archive reports none, and the
[evidence check](../tests/fixed_evidence.py) then rejects the handshake.
The source archive holds the same files as the tag, as `verify` checks.
Compare each check of the new report with the released one:

```sh
tar -xzf "build/release/assets/opentlv-testlab-$version-fixed-e2e.tar.gz" -C build/release
fields='[.implementations[0].checks[] | {check_id, digest, verdict, disposition, response}]'
cmp <(jq -S "$fields" "build/release/opentlv-testlab-$version-fixed-e2e/fixed-report.json") \
  <(jq -S "$fields" build/fixed-report.json)
```

The report also records the Python version, the platform, and the
dependency versions of the run, so its bytes can differ between
environments while every check result stays the same.

## Update the release tools

The `candidate` and `publish` jobs check out OpenTLV/.github at one
reviewed full commit SHA, `63a5c506f72173c8e7aca02c5bd5596c59ad76d7`.
Dependabot does not update this pin. To update it, review the changes to
`scripts/release_notes.py`, `scripts/publish_release.py`, the ruleset
files, and the release policy since the current pin, then replace the SHA
in both jobs and in this document in one pull request. Run the changelog
CLI of the new pin on the current changelog and on a dated rehearsal
section before merging, and rehearse a release with `publish` off after
merging.

Dependabot proposes updates of the pinned actions. Before merging one that
changes an action of the Release workflow, have the allowlist owner allow
the new commit, and for `actions/attest-build-provenance` the
`actions/attest` commit that its `action.yml` pins. Pull request checks do
not run the Release workflow, so a missing entry appears only when a
Release run starts. Keep earlier commits allowed while a failed Release run
may still be re-run, because a re-run uses the workflow files of its
original commit.

[#42]: https://github.com/OpenTLV/opentlv-testlab/issues/42
[release policy]: https://github.com/OpenTLV/.github/blob/main/docs/releases.md
[retry rules]: https://github.com/OpenTLV/.github/blob/main/docs/releases.md#retry-an-interrupted-publication
[enforce and verify immutable tags]: https://github.com/OpenTLV/.github/blob/main/docs/releases.md#enforce-and-verify-immutable-tags
[publisher setup]: https://github.com/OpenTLV/.github/blob/main/docs/releases.md#set-up-the-opentlvgithub-publisher
[test in a disposable repository]: https://github.com/OpenTLV/.github/blob/main/docs/releases.md#test-in-a-disposable-repository
[contribution guidelines]: https://github.com/OpenTLV/.github/blob/main/CONTRIBUTING.md#changelogs
[SemVer 2.0.0]: https://semver.org/spec/v2.0.0.html
