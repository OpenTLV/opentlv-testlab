<!--
SPDX-FileCopyrightText: 2026 Marek Cingel
SPDX-License-Identifier: MIT
-->

# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Breaking Changes

- TestLab runs only with Corpus `44a0a7e36f51ed8c184e5421658b55aca58b0a82` and Probe `45acf36b596d3ef0c4b5e8357dbc1f8d72c0750f`, protocol 2, report version 5 and known-defect declaration version 2. Numbered Corpus schemas and editions, protocol 1 adapters and version 1 declarations are rejected, with no fallback. To keep them, stay on TestLab `v0.2.0` with Corpus `ec448c7021138d6cb1159bcf07990ad88a4dead6` and Probe `e216e60f4790777e44b1ae5d013dd9c90da312bf`. `docs/migration-0.3.0.md` lists the steps for adapters, reports and declarations, how to reproduce earlier runs, and the verification of the new pins. (#101)

### Changed

- The full Fixed TLV runs also select the 288 strict lookup checks, 698 checks in total, so that each report states that keyed lookup is unsupported for the current adapters. The release asset tool requires these requests and lists the counts of each request separately. (#76)
- **Breaking:** Moved the Fixed TLV execution to the release-scoped Corpus and Probe protocol 2, with report version 5 and known-defect declaration version 2. Every adapter declares support for one exact request, and the pin check rejects old or mixed Probe and Corpus inputs. Strict sequence decode selects 410 checks instead of 282. For the previous pins, use TestLab 0.2.0. (#99)

### Added

- Added a Probe adapter for the keyed lookup of the first occurrence with Jhuster/TLV C, only where the Corpus guarantees valid input, which passed its 6 applicable checks on Linux x64. Its report shows strict lookup and strict sequence decoding as unsupported. The decisions for the other ports and the eligibility of go-tlv for keyed lookup are recorded. (#94)
- Added shared build and Probe session support for native OpenTLV adapters in C99 and C++17, with one verified OpenTLV archive for each build and a documented way to register an executable. The strict JSON reader and writer is a separate library that adapters of other C++ libraries can link. The C++ Reader and the candidate cursor now have separate sources. Their commands, identities, declared support and results are unchanged. (#81)
- Added a Probe adapter for the strict keyed lookup of the last occurrence with Python uttlv 0.7.1, which declares 66 of the 96 checks and the limit of its tag numbers, with a hosted smoke scope of five lookup checks. Named checks replace the direct uttlv experiment, except for the iteration order of the keys. (#77)
- Added a Probe adapter for the strict keyed lookup of the last occurrence with Jhuster/TLV Java, which passed its 12 applicable checks on Linux and Windows x64 and replaces the direct Java experiment, and recorded why the C port supports neither strict lookup nor strict sequence decoding. (#78)
- Added the results of each request, which show strict sequence decoding and each keyed lookup view separately with the cause of every check that was not judged. The required checks of every run are recorded by ID, request and digest, so a lost check or withdrawn support fails even with equal totals, and a known-defect declaration counts only for the adapter entry point that it was reviewed for. (#76)
- Bound every Probe report to exactly one reviewed run by adapter, library revision, platform, scope, Corpus snapshot and command. Swapped reports, lost checks with unchanged totals, stale declarations and unsupported configurations now fail verification, release evidence is compared with its selection line by line, and the go-tlv job retains its smoke report. (#100)
- Recorded the evidence baseline of TestLab 0.2.0 before the Corpus migration, with the pins, scope and result of every adapter run, the old and new definition digest of all 282 checks, and a check that reconciles them with a new Corpus snapshot. (#98)

## [0.2.0] - 2026-12-28

### Changed

- Prepared TestLab 0.2.0 with Fixed TLV adapters for go-tlv, tlv-rs and tlv-codec, and direct API experiments for Jhuster/TLV and uttlv. The OpenTLV, Probe and Corpus pins are the same as in 0.1.0. (#74)
- Organized the Probe adapters by language and library under `adapters/<language>/<library>/`, including the OpenTLV adapter with its CMake targets, and documented where to add an adapter. Executable paths, adapter identities and conformance results are unchanged. (#69)

### Added

- Documented how maintainers retain, restore, verify and clean up private finding evidence, and separated the internal record from upstream reporting and disclosure. (#66)
- Added a locked tlv-codec 0.2.3 adapter for strict Fixed TLV sequence decoding. Its handshake selects 51 Corpus checks, including 16 outside the tlv-rs selection, and CI runs a four-case Probe smoke scope on Linux and Windows x64. Its sequence iterator rejects empty values, a documented compatibility mismatch. (#70)
- Reproduced Jhuster/TLV Java's keyed lookups and compared them with the C port on the same Fixed TLV inputs. (#62)
- Recorded four repeatable direct API observations for Python uttlv 0.7.1. Its keyed decode result leaves zero eligible strict-sequence checks. (#63)
- Added a pinned go-tlv v1.1.0 adapter for strict Fixed TLV sequence decoding. Its shared byte-order configuration selects 175 Corpus checks, including 72 outside the Rust adapter's selection. (#60)
- Added a locked tlv-rs 0.3.0 adapter and separate Linux and Windows x64 Probe reports. Both runs passed 154 eligible checks and excluded 128 by length width. (#59)
- Added a pinned, repeatable Jhuster/TLV C API experiment and retained both observations, including the iteration order and values for repeated tags. (#58)
- Evaluated four external Fixed TLV projects, starting with Jhuster/TLV, and documented eligible coverage, observed behavior and the recommended Rust adapter. (#54)
- Verified the generic Fixed TLV cursor and public reader on the same pinned candidate and recorded a separate Probe report for each entry point. (#43)

## [0.1.0] - 2026-12-21

### Changed

- Promote the Fixed TLV integration to stable with the native adapter for OpenTLV 0.2.0, Probe 0.1.0 and Corpus 0.2.0. The release includes the source and the results of 282 conformance checks. (#41)
- Documented the first TestLab prerelease verification, including the signed tag, archive checksums, attestations, Fixed E2E results and release workflow checks. (#42)

## [0.1.0-rc.1] - 2026-12-21

### Changed

- Pinned the audited Fixed TLV edition 1 dataset for the default conformance run, expanding coverage to 282 active decode checks. (#32)
- Described TestLab in the README as the planned integration repository that connects the OpenTLV library to OpenTLV Probe through a native JSON Lines adapter, with its responsibilities, dependency pins, first Fixed TLV test execution, hosted integration and evidence, and the work outside that execution, including benchmarking, and stated that TestLab contains no runner or evaluator and that none of it is implemented yet. (#22)
- Recorded the development readiness of the repository in the governance record, with the clean-checkout and hosted check evidence, the signatures and merge parents of every commit on `main`, the deferred release prerequisites, the Workspace integration status, the design decisions outside the bootstrap, and the known limitations. (#10)
- Recorded the active `main-protection` ruleset for `main` in the governance record, with its rules, required checks and their source, empty bypass list, the first signed regular merge under it, and the rejection paths that remain untested. (#9)
- Recorded the dependency and code security audit in the governance record, including the dependency graph entries, the alert counts, the first Dependabot version update runs, the maintainer's approval of the earlier CodeQL default setup activation, and the items that remain unverified. (#8)
- Recorded the observed `quality` and `workflow-analyzers` check names, their GitHub Actions source app, and the passing pull request and `main` runs in the governance record. (#7)
- Named the actual copyright holder in the MIT license notice instead of the OpenTLV organization. (#4)

### Added

- Added the approved TestLab release signing key and fingerprint for verifying release tags, and recorded the publisher settings and tag protections. (#42)
- Added the release infrastructure: a Full CI workflow that runs `quality`, `workflow-analyzers` with the online audits, `fixed-e2e`, and `findings-workflow` for one exact revision; a Release workflow, dispatched on protected `main` for a reviewed candidate, that validates the changelog version with the organization release tools, runs Full CI, packages a reproducible source archive and the Fixed TLV evidence of that run with `SHA256SUMS`, builds the adapter from the source archive alone, and only with `publish` attests the build provenance of both archives, signs the tag with the organization publisher in the protected `release` environment, publishes the Release, and attaches the verified assets; the release asset tool `scripts/release_assets.py` with its tests in the `quality` check; and the release guide with the artifact contract, the publisher settings, the rehearsal, the recovery limits, and the verification procedure. The publisher settings, the signing identity, the tag rulesets, and the prerelease rehearsal remain pending. (#42)
- Verified the complete findings and known-defect workflow end to end with the new `findings-workflow` check, which runs the pinned Probe CLI with its scripted stub adapter for the fictional `example-tlv` on three checks of the pinned Corpus and takes a synthetic adapter defect through eight runs, new, reproduced, tolerated, beside a new finding, changed, declared again, fixed, and without its declaration, while applying TestLab's registry check, minimal reproduction template, known-defect rules, and Bugs and Findings report to the evidence of each run; it compares every Probe result with the expected one without evaluating any, checks that the evidence holds only its expected files and no credential before uploading it as a public artifact, and documented the verification, its public artifact handling, and a reassessment of merge gating that recommends requiring `fixed-e2e` and `findings-workflow` without changing the ruleset. (#40)
- Integrated reviewed known-defect declarations with Probe: the `fixed-e2e` run passes the committed `known-defects.json` to `opentlv-probe run --known-defects`, so that Probe can tolerate an exactly matching, reviewed, and required declaration of a confirmed defect in the CI result while every verdict and observation stays unchanged, and fails the run when a declaration is stale or lacks evidence; added the `known-defects` check, which requires each declaration to copy the implementation, check ID, definition digest, and canonical observation of a failed Probe check of an open or reported confirmed defect in the findings registry at the pinned OpenTLV revision, with its tests, which also run with the pinned Probe reader in `fixed-e2e`; extended the evidence check to report version 2, its declaration references, the recorded document, the finding dispositions, and declarations out of scope; and pinned Probe `63cd1ee` with report schema 2 and the known-defect contract version 1, without declaring any finding. (#39)
- Published the Bugs and Findings report, generated from the findings registry by the new `report` command of `scripts/findings.py`, which lists confirmed defects, undocumented behavior, limitations, unresolved findings, and raw observations with their status, Probe results as recorded, fixes with regression evidence, and complete decision history, renders only a registry that passes the registry check, and shows record text literally, and added a check that the committed report matches the records and tests with a rendered synthetic example that run in the `quality` check, without re-evaluating Probe results or publishing a release. (#38)
- Documented minimal reproduction and upstream defect reporting with copy-ready reproduction, report, and correction templates, routing by owner, fair-reporting rules, the human approval checklist, confidential handling, the correction workflow, and the traceability between registry records, issues, and reports, and added synthetic examples for an external library and TestLab's own adapter with a correction of a misrouted report, checked against their templates and registry records by tests that run in the `quality` check, without automatic upstream contact. (#37)
- Defined the versioned findings registry for disclosed non-security findings, with stable `TL-YYYY-NNN` IDs, exact implementation identities, classification, ownership and rationale, recorded security reviews and disclosure approvals, Probe check observations with evidence, issue links, fixes with regression evidence, and an append-only decision history, and added its JSON Schema, a consistency check of IDs, lifecycle, required fields, Probe result combinations and non-security disclosure, and tests with synthetic records that run in the `quality` check, pinning jsonschema 4.26.0 in the contributor tool lock. (#36)
- Documented the finding triage and responsible disclosure policy, with the classification and ownership of observations, the security-impact review required before public disclosure, private handling and public CI evidence boundaries, the human-approved decision workflow and escalation paths, and synthetic examples, and without automatic upstream reporting. (#35)
- Added the hosted `fixed-e2e` check for the pinned native build and Fixed TLV conformance run. It preserves Probe's exit status, validates the report, and uploads available evidence on success or failure. (#23)
- Documented and ran the pinned Fixed TLV conformance selection through the Probe CLI. OpenTLV passed all 18 active checks, with zero unsupported. Added instructions to verify the saved report and reproduce the run. (#26)
- Added the native OpenTLV Fixed edition 1 decode adapter for Probe protocol version 1 and validated its observations against the pinned wire schemas and example transcripts. (#24)
- Pinned OpenTLV 0.2.0, Probe `ee3fd56` with its protocol and report contracts, and Corpus snapshot `07e8541`. Added compatibility checks and a C++17/CMake build that verifies the OpenTLV archive and records the library and adapter revisions. (#25)
- Added monthly Dependabot version updates for the action pins and the hash-locked pip requirements with a seven-day cooldown, documented how to review their pull requests, and recorded the dependency graph coverage and the CodeQL default setup for the GitHub Actions workflows in the governance record. (#8)
- Added the `quality` and `workflow-analyzers` CI workflows for pull requests, pushes to `main`, and manual runs, which run the local checks with the hash-locked tools and check every workflow with actionlint and zizmor, with full-SHA action pins and a read-only token, and documented the checks, their security controls, and their limits. (#7)
- Added hash-locked contributor tools and pre-commit hooks that check repository hygiene, encoding, whitespace, line endings, JSON, TOML, YAML, Markdown, and REUSE licensing metadata, and documented the clean-checkout setup, the checks, and the pin update procedure. (#6)
- Defined portable file conventions with EditorConfig and Git attributes that keep text files UTF-8 with LF line endings on every platform, and documented the repository layout, the executable file and ignore rules, and Git commands that check them. (#5)
- Documented the repository purpose, status, and deferred architecture decisions, the development workflow, and the licensing metadata, and added SPDX and REUSE metadata to every file. (#4)
- Documented the repository governance record with the verified repository settings, community defaults, commit signatures, and remaining limitations. (#3)

[Unreleased]: https://github.com/OpenTLV/opentlv-testlab/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/OpenTLV/opentlv-testlab/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/OpenTLV/opentlv-testlab/compare/v0.1.0-rc.1...v0.1.0
[0.1.0-rc.1]: https://github.com/OpenTLV/opentlv-testlab/releases/tag/v0.1.0-rc.1
