<!--
SPDX-FileCopyrightText: 2026 Marek Cingel
SPDX-License-Identifier: MIT
-->

# Finding triage and responsible disclosure

This policy defines how maintainers triage what a TestLab execution
observes, decide who owns it, assess its security impact, and decide
whether and how it is disclosed. It applies equally to OpenTLV and to every
external implementation that TestLab connects to [OpenTLV Probe].

Triage is a human decision. No workflow, script, or bot in TestLab creates
public issues, publishes advisories, or contacts implementation
maintainers.

## Scope

The policy covers every observation that a TestLab execution or its
evidence produces, local or hosted, and every report about such an
observation. It applies to the library under test, TestLab's adapters and
configuration, the [OpenTLV Corpus], and Probe.

Later parts of the findings work build on this policy:

| Part | Defines |
| --- | --- |
| [#36] | The [findings registry](findings-registry.md), its stable IDs, lifecycle and evidence fields |
| [#37] | The [minimal reproduction and upstream report templates](reporting.md) |
| [#38] | The [Bugs and Findings report](findings-registry.md#bugs-and-findings-report), rendered from the registry |
| [#39] | The reviewed [known-defect declarations](known-defects.md) for Probe |
| [#40] | The [end-to-end verification](findings-workflow.md) of the workflow with synthetic evidence, and the reassessment of [merge gating](ci.md#merge-gating) |

The triage record of a finding starts in a private vulnerability report
of TestLab or of the affected repository. It moves to a public GitHub issue
and the [findings registry](findings-registry.md) only after the security
reviewer records an assessment of no security impact and the approver
approves publication. The record of a finding with potential or confirmed
impact stays in the private channel.

## Principles

- **Probe owns verdicts.** Triage interprets a verdict; it never changes
  one. It never edits a report, alters a Corpus expectation, weakens a
  check, or hides a failure. A classification is recorded next to the
  original evidence, not in place of it.
- **Normative evidence decides.** A behavior is judged against the Corpus
  domain contract and case definition, such as [Fixed TLV edition 1], and
  the standards they cite. Agreement between implementations, the number
  of implementations that behave alike, and an implementation's own
  documentation are not normative evidence.
- **Equal treatment.** OpenTLV and external implementations meet the same
  evidence standard, classification rules, security review, and approval
  steps. A finding in a maintainer's own code is not classified more
  favorably or disclosed on a different schedule.
- **Security review first.** Nobody publishes a new finding or sensitive
  evidence before a maintainer records its security-impact assessment.
- **Human approval.** A maintainer approves each public disclosure and
  each contact with the maintainers of an implementation. A person, not
  automation, then carries it out.
- **Corrections stay visible.** A changed classification or owner is
  added to the record with its reason. Earlier decisions and evidence are
  kept.

## Roles

| Role | Responsibility |
| --- | --- |
| Reporter | Anyone who notices an observation. Shares it through the route that the [security screen](#security-impact-review) allows |
| Triager | A TestLab maintainer who reproduces, classifies, and assigns the finding |
| Security reviewer | A TestLab maintainer who records the security-impact assessment |
| Approver | A TestLab maintainer who approves publication and contact with implementation maintainers |

TestLab currently has one maintainer, [@marekcingel], who holds all three
maintainer roles. The record states who made each decision, so the roles
can be separated when more maintainers join.

## Observations

A raw observation is any of the following. It is not yet a finding about
any component.

- A check with the verdict `fail` or `error`.
- A check with the verdict `unsupported`, or with `undeclared_limit` or
  `support_conflict` set.
- A CI result reason such as `no-judged-checks`, or a session that did
  not complete.
- Behavior seen outside Probe, such as a build diagnostic or a report from
  a user.

The [Probe report] defines the verdicts, execution statuses, flags, and CI
results. Probe exit code 3 means that a conformance mismatch is unresolved.
Triage never changes the exit code, verdict, or CI result of a run,
including a run whose finding it later classifies. Only a reviewed
[known-defect declaration](known-defects.md) of a confirmed defect can let
Probe tolerate a matching mismatch, and only in the CI result of a later
run. The `fail` verdict and the observation stay in that report.

## Classification

Each finding has one class and one owner. The class says what the
evidence shows. The owner says which component must change.

| Class | Meaning | Typical next step |
| --- | --- | --- |
| Raw observation | Recorded but not yet triaged | Security screen, then reproduction |
| Confirmed defect | Reproduced at exact revisions, and the behavior contradicts the normative evidence | Report to the owner after approval |
| Unsupported capability | The implementation correctly declares or reports that it does not support a standard, configuration, or request | None; it is not a defect and never counts as a pass |
| Undocumented behavior | The normative evidence does not determine the result, or the behavior is permitted but neither declared nor documented, such as an undeclared limit | Ask the owner to document or declare it; ask the Corpus to clarify the contract if needed |
| Insufficient evidence | The observation cannot be reproduced, its revisions or evidence are incomplete, or its normative basis is unresolved | Collect evidence; keep it open; do not report it upstream |

A finding stays in a class until new evidence or review changes it. An
unresolved disagreement leaves it as insufficient evidence.

### Ownership

| Owner | Owns a finding when |
| --- | --- |
| Library | The library returns a result that contradicts the normative evidence through its public API, without the adapter |
| Adapter | TestLab's adapter maps, encodes, declares, or reports the library's result incorrectly |
| TestLab configuration | A pin, build setting, workflow, or execution command is wrong |
| Corpus | A case, expectation, or domain contract is wrong, ambiguous, or incomplete |
| Probe | Loading, selection, the protocol, execution, evaluation, or the report is wrong |

Use the Probe evidence to choose what to rule out first:

| Probe evidence | Rule out first | How |
| --- | --- | --- |
| `fail` with execution `completed` | Corpus expectation, adapter mapping, library | Check the case against its normative contract, then reproduce through the library's public API without the adapter |
| `error` with `crashed` or `timeout` | Library, adapter | Treat it as a potential vulnerability until reviewed. Reproduce the single case locally, then through the library API |
| `error` with `bad-request` or `protocol-error` | Adapter, Probe | Validate the records against the pinned protocol schemas and compare them with Probe's example transcripts |
| `error` with `harness-error` or `not-run`, or a failed session | Probe, TestLab configuration | Check the pins, the environment, and the session detail in the report |
| `unsupported` with `support_conflict` | Adapter declaration, library | Compare the handshake declaration with the reported support |
| `undeclared_limit` | Adapter declaration | Compare the reported limit with the handshake limits and the library documentation |
| `no-judged-checks` | TestLab configuration, Probe | Check the selection, the pins, and the handshake |

## Security-impact review

A security reviewer records an assessment for every finding before anyone
publishes a new finding or evidence that may be sensitive. A failure that
is already visible in a public run is not a reason to skip the review:
the analysis of its cause can still be sensitive.

Treat a finding as a potential vulnerability until reviewed when it shows,
for example:

- a crash, a timeout, or unbounded memory or time on an input;
- a read or write outside the input or output buffers, or a sanitizer or
  memory-checker report;
- acceptance of malformed or truncated input, or a partial result returned
  for rejected input;
- different results for the same input in different configurations or
  runs, which can enable parser differentials;
- exposure of credentials, tokens, private data, or non-public inputs in
  evidence.

The assessment has one of three outcomes:

| Outcome | Handling |
| --- | --- |
| No security impact | The finding may be handled publicly. Record the rationale in its issue |
| Potential or uncertain impact | Handle privately until the review is complete |
| Confirmed vulnerability | Handle privately and coordinate disclosure under the [security policy] |

Record each assessment with its outcome, the reviewer, the date, the
revisions assessed, and the rationale. A public issue carries only an
assessment of no security impact. Any other assessment stays in the private
channel.

## Private handling

Handle a potential or confirmed vulnerability only through the private
routes of the [security policy]:

- **OpenTLV repositories.** Use the private vulnerability report of the
  affected repository. For TestLab itself, use its
  [private vulnerability report form]. If the finding spans repositories,
  or the repository offers no private report, use the
  [central private report form].
- **External implementations.** After the approver agrees, a maintainer
  contacts the implementation through the private route that its own
  security policy names. Without a published route, ask its maintainers
  privately for one. Never use a public issue to ask.
- **Local work.** Keep reproducers, inputs, and reports in the ignored
  `build/` directory or in the private channel. For a fix, use the
  temporary private fork of the repository security advisory. Keep and clean
  up evidence as described in [private evidence](#private-evidence).

Until the review is complete, do not create any public exploratory
artifact for the finding: no public issue, discussion, comment, pull
request, branch, commit, Corpus case, workflow run, artifact, or gist. A
pushed branch or pull request starts public CI, which publishes its logs.

Disclosure timing is agreed with the affected maintainers and the reporter
where possible, and recorded in the private channel. No deadline publishes
a finding automatically.

## Private evidence

The shared [security policy] separates the internal record, the upstream
report, and the public advisory, and says where evidence may be kept. This
section adds TestLab's procedure for keeping, restoring, and cleaning up the
evidence of a private finding. If the two differ, the stricter rule applies.

### Internal record

The internal record is the private technical record of one finding: the
private vulnerability report, or a draft repository security advisory that
a maintainer opens for it. For a finding in an external implementation, use
a draft advisory in TestLab.

The record is neither the report to the owner nor the public advisory. Its
state says nothing about whether the finding was reported or disclosed; see
[private lifecycle](reporting.md#private-lifecycle). Never publish the
internal record. Write a public advisory as a separate, reviewed text.

Keep in the record:

- the capture fields of the [decision workflow](#decision-workflow), the
  [minimal reproduction](reporting.md#minimal-reproduction), and the
  security-impact assessment;
- the decision history: each classification, owner, approval, contact, and
  exception, with its date, the person who decided, and the reason. Append
  entries; correct an earlier one with a new entry;
- the evidence appendix.

### Evidence appendix

Collect the evidence in a new directory, such as
`build/issue_<name>/evidence-01/`. Use a neutral task name that does not
reveal the finding. Include:

| Part | Content |
| --- | --- |
| Original reports | Each report as received, and each Probe report as written, before any edit or redaction |
| Provenance | For each file: its source, who obtained it and when, and the command and exact revisions that produced it |
| Reproduction material | Inputs, programs, build commands, toolchain versions, and lock files |
| Logs | Complete output of the runs that support a decision, including failed attempts |
| `SHA256SUMS` | The SHA-256 manifest of every other file in the directory |

Preserve original bytes. Do not reformat a file, change its line endings, or
open and save it in an editor. Use only regular files and directories in a
set; replace a link with a copy of its target and record that. Put a
redacted or converted copy beside the original under another name, and
record how it was made. Keep credentials out of the evidence and follow the
leaked credential procedure of the [security policy] instead; record that a
value was removed.

Do not change a set after its manifest is recorded. Add later evidence as a
new set, such as `evidence-02/`, with its own manifest.

In a POSIX shell with GNU tools, such as Git Bash or WSL, create the
manifest and the archive in the task directory:

```sh
(cd evidence-01 && find . -type f ! -path ./SHA256SUMS -print0 | LC_ALL=C sort -z | xargs -0 sha256sum -b > SHA256SUMS)
tar -czf evidence-01.tar.gz evidence-01
sha256sum -b evidence-01/SHA256SUMS evidence-01.tar.gz
```

Record both printed digests, the number of files, and where the archive is
stored in the text of the internal record, not only inside the archive.

### Storing evidence

Before storing anything, check who can read the location: the collaborators
of the advisory and its fork, or the recipients of the mail.

| Location | Use | Check first |
| --- | --- | --- |
| Text of the internal record | Default for a small archive, encoded as Base64 | Advisory collaborators |
| Attachment on GitHub | Not for evidence, unless the check shows that it is private | GitHub [serves files attached in a public repository][attaching files] to anyone with the URL. Attach a harmless synthetic file in the same place and open its URL in a signed-out browser session |
| Temporary private fork | Encrypted archive that is too large for the text | Fork collaborators. Use a separate branch that is never part of a pull request, because merging the advisory merges its open pull requests |
| Contact mailbox of the [security policy] | Encrypted archive that is too large for the text, or that must outlive the fork | Recipients and the mail size limit |
| Other external storage | Not used. The shared policy does not list it, and a link that opens for anyone with the URL is never private | A change of the shared policy, then access, retention, and deletion |

[Publishing an advisory deletes its temporary private fork][publishing an advisory].
The fork must therefore never hold the only remaining copy of any evidence.
Before anyone publishes the advisory, or deletes the fork earlier for any
other reason, store the evidence in another allowed location, restore it
from there, and verify it.

To put a small archive in the text, encode it and paste the output into a
fenced code block:

```sh
base64 evidence-01.tar.gz > evidence-01.tar.gz.b64
```

Base64 only makes the bytes safe to paste. It is not encryption: anyone who
can read the text can read the evidence. If the encoded archive makes the
record hard to use or does not fit, encrypt the archive and store it as a
file:

```sh
gpg --symmetric --cipher-algo AES256 evidence-01.tar.gz
sha256sum -b evidence-01.tar.gz.gpg
```

Record the digest of the encrypted file too. Share the passphrase through a
different channel from the archive, and keep it in the maintainer's password
manager. The internal record names where it is kept, never its value. An
archive whose passphrase is lost is lost evidence.

### Restoring and verifying

Restore from the stored copy, not from the local original, into a new
directory. Download the encrypted file, or copy the Base64 text from the
saved record to `restore/evidence-01.tar.gz.b64`. The restored files are
untrusted; do not run them during verification.

```sh
mkdir restore && cd restore
# Archive stored as Base64 text; the web form can change line endings
tr -d '\r' < evidence-01.tar.gz.b64 | base64 -d > evidence-01.tar.gz
# Archive stored as an encrypted file
gpg --output evidence-01.tar.gz --decrypt evidence-01.tar.gz.gpg
```

Use the one command that applies, then check the archive before extracting
it:

```sh
sha256sum -b evidence-01.tar.gz
# Names outside evidence-01/
tar -tzf evidence-01.tar.gz | grep -v '^evidence-01/'
# Names with a parent directory component
tar -tzf evidence-01.tar.gz | grep -E '(^|/)\.\.(/|$)'
# Entries other than regular files and directories, such as links
tar -tvzf evidence-01.tar.gz | grep -v '^[-d]'
```

Extract the archive only if its digest equals the recorded one and the other
three commands print nothing. Otherwise do not extract it; keep it and
record the failure. A matching digest shows that the archive is the recorded
one, not that it is safe to extract. Apply the same checks, with the
expected directory name, to any archive received as evidence before
extracting it in an isolated environment.

Extract into the new `restore/` directory and verify the content:

```sh
tar -xzf evidence-01.tar.gz
sha256sum -b evidence-01/SHA256SUMS
(cd evidence-01 && sha256sum --check --strict SHA256SUMS)
find evidence-01 -type f ! -path evidence-01/SHA256SUMS | wc -l
```

Verification passes only if both digests equal those in the text of the
internal record, every manifest line reports `OK`, and the file count is the
recorded one. The manifest check alone does not notice an added file or a
replaced manifest. Stop at the first mismatch, keep every copy, and record
the failure. Never regenerate a manifest to make a check pass.

Record the result, the date, and which of these it shows:

| Kind | What it shows |
| --- | --- |
| Exact restoration | The restored bytes match the original digests |
| Reproducible build or run | The recorded sources and commands produce the result again. A rebuilt file can have another digest; it does not replace the original, and a matching behavior is not an exact restoration |
| Local-only process record | Something that happened once, such as a terminal session, a timing, or a crash that does not recur. It cannot be rebuilt. Preserve its original output, or record that only a summary remains |

### Retention and cleanup

Keep the internal record, its decision history, and its evidence while the
finding is open, and afterwards for as long as they are needed to verify the
fix and answer questions. Closing the finding or publishing an advisory
does not remove them. The approver approves any later deletion and records
the reason.

Git ignores `build/`, so a file there has no other copy and any cleanup can
destroy it. Remove a task directory that holds private evidence only when
all of the following are true:

- [ ] Every evidence set was restored from its stored copy and verified, and
  the result is in the internal record.
- [ ] The storage location outlives the cleanup, and the only remaining
  copy is not in a temporary private fork, even if no deletion of the fork
  is planned.
- [ ] Each remaining file is in a verified set, can be produced again from
  recorded sources and commands, or is recorded as not needed. This includes
  uncommitted changes and unpushed commits in nested checkouts.
- [ ] No open step still needs the working copy, or the record says why it
  is kept and until when.
- [ ] The full path is the directory of this task, and its listing shows
  nothing from another task.

Then delete that one directory, including its archives, decrypted copies,
and restore directory. Do not use `git clean` or remove all of `build/`.
Delete downloaded copies outside `build/` too, and record the date.

After disclosure or closure, remove working copies and access that are no
longer needed, as the [security policy] requires.

### Synthetic demonstration

This example uses invented content and no real finding. It creates a set
with bytes that a text conversion would change, stores it as Base64 with
changed line endings, restores it, and shows that a modified file is
detected. Save it as a script and run it with Bash from the repository root:

```sh
set -eu
mkdir -p build/issue_evidence-demo
cd build/issue_evidence-demo
mkdir evidence-01 restore
printf 'Synthetic report\r\nno final newline' > evidence-01/report.txt
printf '\000\001\377\r\n' > evidence-01/input.bin
printf 'Source: invented for this example\n' > evidence-01/provenance.txt
(cd evidence-01 && find . -type f ! -path ./SHA256SUMS -print0 | LC_ALL=C sort -z | xargs -0 sha256sum -b > SHA256SUMS)
manifest=$(sha256sum < evidence-01/SHA256SUMS)
tar -czf evidence-01.tar.gz evidence-01
archive=$(sha256sum < evidence-01.tar.gz)

base64 evidence-01.tar.gz | sed 's/$/\r/' > restore/evidence-01.tar.gz.b64

cd restore
tr -d '\r' < evidence-01.tar.gz.b64 | base64 -d > evidence-01.tar.gz
test "$(sha256sum < evidence-01.tar.gz)" = "$archive"
if tar -tzf evidence-01.tar.gz | grep -v '^evidence-01/'; then exit 1; fi
if tar -tzf evidence-01.tar.gz | grep -E '(^|/)\.\.(/|$)'; then exit 1; fi
if tar -tvzf evidence-01.tar.gz | grep -v '^[-d]'; then exit 1; fi
tar -xzf evidence-01.tar.gz
test "$(sha256sum < evidence-01/SHA256SUMS)" = "$manifest"
(cd evidence-01 && sha256sum --check --strict SHA256SUMS)
test "$(find evidence-01 -type f ! -path evidence-01/SHA256SUMS | wc -l)" -eq 3
diff -r ../evidence-01 evidence-01

printf 'x' >> evidence-01/input.bin
if (cd evidence-01 && sha256sum --check --strict SHA256SUMS); then exit 1; fi
echo 'Restored exactly; modified file detected'
```

The manifest contains these lines on every platform:

```text
5b67fc778b067e90ba58cc6b058f2295d0e48f1e8a23651a78b73ec256d8eb49 *./input.bin
59288a518c245f5f2d1d07f133a0f0ed5c0706eff21026cb1aa045486fde0885 *./provenance.txt
abe87d71832c0f0f9abb78ddecab5bb99aeb4d53f3b63556b39c308aaa2e4624 *./report.txt
```

The first check reports `OK` for all three files, and the second reports
`FAILED` for `input.bin`. The cleanup prerequisites hold, because the
command above produces every file again, so remove only this directory from
the repository root:

```sh
rm -r build/issue_evidence-demo
```

## Public CI evidence

TestLab's hosted runs and their [evidence artifacts](ci.md#fixed-tlv-conformance)
are visible to the public. A public run may contain only:

- reviewed cases from a pinned, public Corpus snapshot;
- the Probe report, the selection, the dependency pins, the known-defect
  declarations, and the build provenance that the workflow records;
- the synthetic evidence of the
  [findings workflow verification](findings-workflow.md#public-artifact-handling),
  which a check limits to its expected files before the upload;
- no secrets, tokens, credentials, or non-public inputs.

If a public run unexpectedly shows a potential vulnerability, such as a
crash on a Corpus case:

1. Report it privately. Do not comment on, link, or rerun it publicly to
   confirm it.
2. Keep the check result as it is. Never mark the run as passed or
   suppress the failure.
3. The security reviewer decides whether the run's logs and artifact
   expose more than the public inputs already do. If they do, a maintainer
   may delete them and records the reason privately.

A case written to reproduce a vulnerability enters a public Corpus
snapshot only after disclosure is agreed.

## Decision workflow

1. **Capture.** In the private channel, record the TestLab commit and pins, the implementation
   name, version, and revision, the Probe and Corpus commits, the check ID,
   definition digest, verdict, execution status, observation, exit code,
   and the run URL or the SHA-256 of the local report.
2. **Screen.** The security reviewer screens the observation. A potential
   vulnerability continues only in the private channel. With an assessment
   of no security impact, the record may move to a public issue.
3. **Reproduce.** Reproduce the observation from a clean checkout at the
   recorded revisions. Reduce it to the smallest input and configuration
   that still show it, and record it with the
   [minimal reproduction template](reporting.md#minimal-reproduction).
4. **Establish the normative basis.** Cite the Corpus case and domain
   contract that determine the expected result. Confirm that the
   expectation itself is correct.
5. **Classify and assign.** Choose the class and the owner, and record the
   rationale and the evidence that supports it. A disclosed finding keeps
   them in its [registry record](findings-registry.md).
6. **Approve.** The approver approves publishing the finding, reporting it
   to its owner, and contacting the maintainers of an external
   implementation. Each approval is recorded.
7. **Act.** A person opens the issue or private report in the owner's
   tracker with the [upstream report template](reporting.md#upstream-report).
   Nothing is reported upstream for unsupported capabilities or
   insufficient evidence.
8. **Follow up.** Record the owner's response, the fix, and the regression
   evidence that shows it. Reclassify with the reason when evidence
   changes, and correct a wrong report as described in
   [corrections](reporting.md#corrections). The registry record keeps every
   decision in its [history](findings-registry.md#decision-history). For a
   private finding, the [internal record](#internal-record) keeps them, and
   [private follow-up](reporting.md#private-follow-up) applies.

## Escalation paths

| Situation | Escalate to |
| --- | --- |
| Potential or confirmed vulnerability in an OpenTLV repository | Private vulnerability report of that repository |
| Vulnerability spanning repositories | [Central private report form] |
| Vulnerability in an external implementation | Its private security route, after approval |
| Exposed credential in evidence | The leaked credential procedure of the [security policy] |
| Doubt about a case or contract | An issue in the Corpus; the verdict stands until the Corpus changes |
| Defect in loading, protocol, evaluation, or the report | An issue in Probe |
| Adapter or configuration defect | An issue in TestLab |
| Disagreement about class or owner | The approver; the finding stays insufficient evidence until decided |
| No response from an external maintainer | The approver decides the next step and records it; nothing is published automatically |

## Synthetic examples

These examples are fictional. `example-tlv` is not a real library, and
`fixed.flat.NNNNNN/decode` stands for any check. They show the decisions
only; none of them reports a real defect.

| Probe evidence | Decision |
| --- | --- |
| `example-tlv` rejects empty input with `fail`. The Fixed edition 1 contract accepts empty input as an empty sequence | No security impact. Confirmed defect, owned by the library after a direct API call also rejects it. Reported publicly after approval |
| Several libraries accept a truncated value that the case rejects | Potential vulnerability, because truncated input is accepted. Handled privately. Majority agreement does not make the case wrong; the contract decides |
| `example-tlv` returns `unsupported` for 8-octet lengths and declares only widths 1 to 4 | Unsupported capability. Not a defect, not a pass, nothing to report |
| `example-tlv` reports a 64 KiB input limit that its handshake does not declare, so `undeclared_limit` is set | Undocumented behavior. Owned by the adapter if the library documents the limit, otherwise by the library |
| The library API returns the right tag, but the adapter writes it in the wrong byte order | Confirmed defect owned by the adapter. Fixed in TestLab under the same rules as any library |
| One hosted run reports `timeout`; it does not recur at the same revisions locally or on a rerun after review | Reviewed as no reproducible impact. Insufficient evidence; kept open, not reported upstream |
| The adapter returns `crashed` on a boundary case | Potential vulnerability. No public issue, branch, or rerun; reproduced locally and reported privately |

## Limits

- No automation enforces this policy. Reviewers check it in issues and pull
  requests.
- With one maintainer, the triager, security reviewer, and approver are the
  same person.
- The `fixed-e2e` check is not required for merge. Triage is ready, and
  whether to require it is the maintainer's decision; see
  [merge gating](ci.md#merge-gating).

[#36]: https://github.com/OpenTLV/opentlv-testlab/issues/36
[#37]: https://github.com/OpenTLV/opentlv-testlab/issues/37
[#38]: https://github.com/OpenTLV/opentlv-testlab/issues/38
[#39]: https://github.com/OpenTLV/opentlv-testlab/issues/39
[#40]: https://github.com/OpenTLV/opentlv-testlab/issues/40
[@marekcingel]: https://github.com/marekcingel
[OpenTLV Probe]: https://github.com/OpenTLV/opentlv-probe
[OpenTLV Corpus]: https://github.com/OpenTLV/opentlv-corpus
[Fixed TLV edition 1]: https://github.com/OpenTLV/opentlv-corpus/blob/main/fixed/README.md
[Probe report]: https://github.com/OpenTLV/opentlv-probe/blob/main/docs/report.md
[security policy]: https://github.com/OpenTLV/opentlv-testlab/security/policy
[attaching files]: https://docs.github.com/en/get-started/writing-on-github/working-with-advanced-formatting/attaching-files
[publishing an advisory]: https://docs.github.com/en/code-security/security-advisories/working-with-repository-security-advisories/publishing-a-repository-security-advisory
[private vulnerability report form]: https://github.com/OpenTLV/opentlv-testlab/security/advisories/new
[central private report form]: https://github.com/OpenTLV/.github/security/advisories/new
