<!--
SPDX-FileCopyrightText: 2026 Marek Cingel
SPDX-License-Identifier: MIT
-->

# Run the Fixed TLV conformance checks

Follow the [clean-checkout build](dependencies.md#build-from-a-clean-checkout)
through the pin check and native build. From the TestLab root, with the
Probe environment active, run this command directly. A multi-configuration
build on Windows uses `build/adapter/Release/opentlv-adapter.exe` after
`--`.

```sh
fixed='--request urn:opentlv:corpus:standard:fixed flat'
requests="$fixed decode strict sequence $fixed lookup strict first $fixed lookup strict last $fixed lookup strict any"
opentlv-probe run --corpus build/deps/opentlv-corpus $requests \
  --known-defects known-defects.json --report build/fixed-report.json -- build/adapter/opentlv-adapter
```

Probe uses the conformance collection. The requests select 698 checks: 410 of
the strict sequence decode, the only request that the adapter declares, and 96
of each strict lookup view. Probe reports the 288 lookup checks as unsupported,
so that the report states this support explicitly. The
[results of each request](request-results.md) are never added up.
Without `--request`, Probe selects all 1,596 checks. `--known-defects` applies TestLab's
[known-defect declarations](known-defects.md). A declaration changes only the disposition of a failed check
and the CI result; every verdict and observation stays as Probe evaluated
it.
Probe writes the JSON report, version 5, to the named file, prints its summary to
stderr, and returns its own exit code. Keep the report as written, including
on a nonzero exit when a report is available. Use a fresh output path or
build directory for each run whose evidence you want to keep.

## Verify the report

Use the same pinned Probe environment and checkouts. The following commands
validate the saved file against the Draft 2020-12 schema verified by the pin
check, and its declaration references with Probe's own report check. They
also compare every reported check ID, definition digest and lifecycle state
with the selection printed by Probe.

```sh
opentlv-probe select --corpus build/deps/opentlv-corpus $requests > build/fixed-selection.tsv
python - <<'PY'
import json
from pathlib import Path

from jsonschema import Draft202012Validator
from opentlv_probe import report_error

report = json.loads(Path("build/fixed-report.json").read_bytes())
schema = Path("build/deps/opentlv-probe/src/opentlv_probe/report/schemas/report-5.schema.json")
Draft202012Validator(json.loads(schema.read_bytes())).validate(report)
if report_error(report) is not None:
    raise SystemExit(report_error(report))

implementation, = report["implementations"]
checks = implementation["checks"]
reported = [(c["check_id"], c["digest"], c["state"]) for c in checks]
selected = Path("build/fixed-selection.tsv").read_text(encoding="utf-8").splitlines()
if ["\t".join(row) for row in reported] != selected:
    raise SystemExit("Report and pinned Probe selection differ")

print(implementation["adapter"], implementation["implementation"])
print(report["reproduction"], report["selection"], report["corpus"]["snapshot"])
for group in implementation["groups"]:
    print(group["request"], group["counts"])
print(report["ci"])
print(report["known_defects"]["sha256"], implementation["declarations"])
for check in checks:
    print(check["check_id"], check["verdict"], check["disposition"], check["support"], check["response"],
          "undeclared_limit", check["undeclared_limit"])
PY
```

With the dependency checkouts in `build/deps/`, the same checks and more,
as the hosted job runs them, are:

```sh
python tests/fixed_evidence.py --run opentlv-reader
```

It needs `build/probe-exit.txt` with the exit status of the run, and a clean
checkout, because the adapter reports its TestLab revision.

### Evidence of each run

The [evidence check](../tests/fixed_evidence.py) accepts a report only as the
run that it names. Adapters can have equal check records, so it compares the
adapter, library revision, platform, scope and command as well.

| `--run` | Adapter | Scope | Required checks | Report |
| --- | --- | --- | ---: | --- |
| `opentlv-reader` | Public Reader, OpenTLV release | Full, 698 checks | 410 | `build/fixed-report.json` |
| `candidate-reader` | Public Reader, OpenTLV candidate | Full, 698 checks | 410 | `build/fixed-candidate/reader-report.json` |
| `candidate-cursor` | Generic cursor, OpenTLV candidate | Full, 698 checks | 410 | `build/fixed-candidate/cursor-report.json` |
| `tlv-rs` | tlv-rs | Full, 698 checks | 226 | `--report` |
| `jhuster-java` | Jhuster/TLV Java | Full, 698 checks | 12 | `--report` |
| `jhuster-c` | Jhuster/TLV C | Full and valid-input lookups, 902 checks | 6 | `--report` |
| `go-tlv-smoke` | go-tlv | Smoke, 4 checks | 3 | `--report` |
| `tlv-codec-smoke` | tlv-codec | Smoke, 4 checks | 3 | `--report` |
| `uttlv-smoke` | uttlv | Smoke, 16 checks | 5 | `--report` |

A required check needs a `pass`, or a `fail` that a current
[declaration](known-defects.md) matches. Every other check must be
`unsupported`. The required checks of `jhuster-java` and
`uttlv-smoke` belong to the strict lookup of the last occurrence, those of `jhuster-c`
to the valid-input lookup of the first occurrence, and those of all
other runs to the strict sequence decode. The full scope has its 410 checks and the
288 strict lookup checks. `jhuster-c` also selects the 204 checks of the three
valid-input lookups. The smoke scopes of go-tlv and tlv-codec select only the
decode. That of uttlv selects all four requests for one decode case and five lookup
cases.

[`tests/required-checks.tsv`](../tests/required-checks.tsv) records the required
checks of each run by check ID, request and definition digest. The check compares
this record with the pinned Corpus and the reviewed requests and configurations
of each library, never with the handshake. It names each lost check with its
request, also when another check replaced it and the totals stayed the same. All
checks of the [baseline](pre-migration-baseline.md) must still be selected with
their reviewed digest and the same support.

For an intentional change of an adapter, a scope or the pins, change `RUNS` in the
script, write the record again and review its diff in the pull request:

```sh
python tests/fixed_evidence.py --write-required
```

### Several entry points of one library

Adapters can test different API paths of the same library revision, as the
candidate Reader and cursor do. Give each entry point its own adapter name,
command, report path and entry in `RUNS`. Never change the library revision to
tell them apart. List the runs that are complete only together in `SETS`.
`--set candidate` verifies both candidate reports and fails if one is missing.

Probe matches a known-defect declaration by library, not by adapter. Each run
therefore names its declaration document and, in `known`, the declarations that
were [reviewed for this entry point](known-defects.md#entry-points).

All these runs use one adapter session and report version 5. Version 6 is for
runs with isolation or resource limits, which TestLab does not use. The check
rejects it and every older version.

To check a report from a CI artifact, use a clean checkout of the TestLab
commit in its toolchain record, with the pinned Probe and Corpus:

```sh
python tests/fixed_evidence.py --run tlv-rs --platform win32 \
  --report <artifact>/build/tlv-rs/report.json --provenance <artifact>/build/tlv-rs/toolchain.txt
```

`--platform` is `linux` or `win32`, and the current platform by default.
`--provenance` also requires the TestLab commit and the toolchain platform of
the build. The handshakes of all adapters except the OpenTLV ones do not name the
TestLab commit, so only this record binds their reports to it.

Keep the [dependency pins](../pins.json) and `known-defects.json` with the
report. The pins identify the Probe and Corpus commits, and the report
records the SHA-256 of the declaration document. The handshake records the adapter and
OpenTLV revisions. The report also records the CLI arguments, Python and
dependency versions, the hash of every Corpus input file, negotiated
protocol and effective session controls.

## Fixed candidate comparison

This section records the comparison at the pins of TestLab 0.2.0. In two
local runs, Probe judged the same 282 checks against the Corpus
expectations. The candidate comparison is run manually.
The [hosted `fixed-e2e` job](ci.md#fixed-tlv-conformance) exercises the
release-pinned public reader. Each executable identifies its entry point in the
handshake and reproduction command. Both use the same code to render tag
and value octets and map truncation diagnostics.

| Candidate entry point | Judged passes | Mismatches | Unsupported | Execution errors | Report |
| --- | ---: | ---: | ---: | ---: | --- |
| `opentlv::format_reader::next`, with `opentlv::format::init(fixed_format)` | 282 | 0 | 0 | 0 | [Generic cursor](evidence/fixed-candidate/cursor-report.json) |
| `opentlv::reader::next`, with `fixed_format` | 282 | 0 | 0 | 0 | [Public reader](evidence/fixed-candidate/reader-report.json) |

Each run exited 0 with 268 acceptances and 14 rejections. Cases 8 and 9
returned tag `1234` from opposite wire orders. Case 253 preserved the
leading zero in `00123456789abcde`. All 14 rejections had an exact reason
match, including three truncated tags, three lengths and eight values.

| Input | Run provenance |
| --- | --- |
| OpenTLV | Candidate `4199cd2d13070e3ee3ce630dca1765c8b76bcd26`, project version 0.2.0 |
| Corpus | `ec448c7021138d6cb1159bcf07990ad88a4dead6`, default active conformance collection |
| Probe | `e216e60f4790777e44b1ae5d013dd9c90da312bf`, version 0.1.0, protocol 1 and report schema 2 |
| Native adapter | Working tree build, `main.cpp`, which then held both the Reader and the cursor, SHA-256 `6b585638b60599549e519688ae6a851b5fe409e27e7fddc3d0bc14baf12ca726`. The handshake omits the optional TestLab revision for this build. |
| Environment | Linux x86-64, GCC 15.2.0, Python 3.14.4, jsonschema 4.26.0 |

The retained reports include expectations from the
[MIT-licensed Corpus](https://github.com/OpenTLV/opentlv-corpus/blob/ec448c7021138d6cb1159bcf07990ad88a4dead6/LICENSE).
Probe owns the expectations during evaluation. Its adapter requests carry
only the operation, configuration, input, standard and correlation ID.

### Reproduce the candidate comparison

From the TestLab root, use the [dependency setup](dependencies.md#build-from-a-clean-checkout)
to prepare and verify the pinned Probe environment and Corpus checkout.
Activate that environment. In a POSIX shell, build both adapter targets
against the candidate archive. CMake verifies its SHA-256 against
`fixed_candidate` in [pins.json](../pins.json).

```sh
set -eu
candidate=$(python -c 'import json; print(json.load(open("pins.json"))["fixed_candidate"]["commit"])')
src=build/deps/fixed-candidate
if [ ! -e "$src/.git" ]; then
  git clone --no-checkout https://github.com/OpenTLV/opentlv.git "$src"
fi
git -C "$src" switch --detach "$candidate"
out=build/fixed-candidate
python "$src/scripts/package_source.py" --ref "$candidate" --output-dir "$out/source"
cmake -S . -B "$out" -DCMAKE_BUILD_TYPE=Release \
  -DFIXED_CANDIDATE_ARCHIVE="$out/source/opentlv-0.2.0-source.tar.gz"
cmake --build "$out" --target opentlv-adapter opentlv-format-cursor
```

Run each executable in its own Probe session. The evidence check verifies
the schema, adapter and library identities, selection, counts and exit
status. The release baseline uses its own build and report paths.

```sh
fixed='--request urn:opentlv:corpus:standard:fixed flat'
requests="$fixed decode strict sequence $fixed lookup strict first $fixed lookup strict last $fixed lookup strict any"
for api in reader cursor; do
  case "$api" in
    reader) binary=opentlv-adapter ;;
    cursor) binary=opentlv-format-cursor ;;
  esac
  code=0
  python tests/adapter.py --candidate "$binary" "$out/$binary" \
    build/deps/opentlv-probe/src/opentlv_probe/protocol build/deps/opentlv-corpus
  opentlv-probe run --corpus build/deps/opentlv-corpus $requests --known-defects known-defects.json \
    --report "$out/$api-report.json" -- "$out/$binary" || code=$?
  echo "$code" > "$out/$api-exit.txt"
done
python tests/fixed_evidence.py --set candidate
```

The retained reports belong to the previous pins, so their digests and report
version differ from a new run. Match old and new checks by ID with the
[baseline](pre-migration-baseline.md#old-and-new-checks), which lists both
digests and the verdict of each entry point.

## Known-defect declarations, local execution

The run with the declarations of [#39] used Probe at
`63cd1ee220dab0e6d253208b1012d898fdc552f3`, the same Corpus pin and
OpenTLV 0.2.0, and the empty `known-defects.json`. It was built with GCC
15.2.0, CMake 4.2.3 and Python 3.14.4 on Linux, from a local clone of
these changes before they were committed. The compatibility check passed
for both checkouts, the installed Probe contracts, including the
known-defect contract and report schema 2, and the OpenTLV archive.

Probe wrote report version 2 and judged and passed all 282 checks, with
0 known and 0 unresolved findings and no declarations. The process exited 0
with CI result `success`, and the [evidence check](../tests/fixed_evidence.py)
passed. The baseline below is unchanged.

Local runs with a temporary wrapper that changed the observation of
`fixed.flat.000012/decode` to an empty acceptance, and with temporary
declarations, confirmed the integration. The wrapper and the declarations
were not committed, and no real defect is declared.

| Run | Check | Declaration | Exit code |
| --- | --- | --- | --- |
| Changed observation, no declaration | `fail`, `unresolved` | None | 3 |
| Changed observation, exact reviewed declaration | `fail`, `known` | `matched` | 0 |
| Changed observation, declaration of another observation | `fail`, `unresolved` | `stale`, `observation-changed` | 1 |
| Unchanged adapter, the same declaration | `pass` | `stale`, `passed` | 1 |
| Invalid declaration document | Not run | Refused | 2, no report |

In each report, Probe's report check found no violation, the other 281
checks passed, and the `fail` verdict and the observation of the changed
check were kept. The declaration and disposition checks of the evidence
check accepted the reports of the second to fourth runs, and refused the
fourth with its declaration changed to `out-of-scope`.

## Complete dataset, local execution

The default conformance selection at Corpus commit
`9979244b61c6ee5d2e6c5c00ad4c82c651b00d6d` selected 282 active checks.
Probe attempted, judged and passed all 282. The process exited 0 and the
report recorded CI result `success`. The failed, unsupported, not
applicable and error counts were all zero.

| Case ID suffix | Accepted | Rejected |
| --- | ---: | ---: |
| 000001–000018, initial cases | 11 | 7 |
| 000019–000274, tag and length configuration matrix | 256 | 0 |
| 000275–000282, boundary and malformed inputs | 1 | 7 |
| Total | 268 | 14 |

Every reported observation matched its pinned case definition, including
the accepted element sequences and the exact rejection reasons. Three
inputs ended in a tag, three in a length field and eight in a value.
The [evidence check](../tests/fixed_evidence.py) validated the original
report against the pinned schema, matched the ordered check IDs, definition
digests and states to the selection, and verified the handshake revisions,
Corpus file hashes and process exit status. The report's SHA-256 was
`cdac5b1c5b94631b8fdadc6f16bb64226ca037a5b1339418d5a41ca66ec6b9ef`.

The local Release build used the clean adapter source at TestLab commit
`7d81f7a3e700cd1451f3f4f056a437997f900d57`, CMake 4.2.3 and GCC
15.2.0 on Linux. It linked OpenTLV 0.2.0 from the verified release
archive. The run used the updated Corpus pin and Probe at
`ee3fd56f1171e0c22b52b162f5ad7b9c5622e2fb` with Python 3.14.4 and
jsonschema 4.26.0. The dependency check passed for both checkouts,
the installed Probe contracts and the OpenTLV archive. Hosted verification
of this dataset and its retained artifact is pending.

## Initial 18-check local execution

The clean TestLab checkout was `2ad78c6dcf3ce5dc9ef94a480359af4fb5d7ca66`
(`opentlv-adapter` version `0.1.0-dev`). It used OpenTLV 0.2.0 at
`63cde84f5b7f7f45785e29eff58e30c5bb7caf4c`, Probe `0.1.0.dev0` at
`ee3fd56f1171e0c22b52b162f5ad7b9c5622e2fb`, and Corpus at
`07e8541618ca216a83d4c7d995eadf5e58291cbb`. The Release build used GCC
15.2.0 on Linux. Probe ran with Python 3.14.4 and jsonschema 4.26.0,
negotiated protocol 1 and wrote report schema `urn:opentlv:probe:schema:report:1`.
The SHA-256 of this run's report was
`50eded10bc6d326e430ee6120069156e04fb7c2bc3a9ec85212df32fe8d32d96`.
The report includes the absolute Corpus path, so its file hash can differ
between checkouts.

Probe selected, attempted, judged and passed all 18 checks, from
`fixed.flat.000001/decode` through `fixed.flat.000018/decode`. The session
completed with CI result `success` and exit code 0.

| Checks (case ID suffix) | Adapter observations |
| --- | --- |
| 000001–000007 | Accepted empty input, single and multiple elements, repeated tags in input order, empty values and a zero tag. |
| 000008–000011 | Accepted mixed tag and length byte orders and wide fields. Both mixed-order cases returned tag `1234` and value `aabbcc`. |
| 000012–000015 | Rejected two truncated tags and two truncated lengths. Probe recorded an exact reason match for each. |
| 000016–000018 | Rejected three truncated values with reason `truncated.value`. Probe recorded three exact matches. |

The handshake declared all Fixed flat configurations, strict sequence
decode and the `native-input-size` limit. Probe reported zero
`unsupported`, `undeclared_limit` and `support_conflict`. For a run that
does report an unsupported check, inspect its `support`, `execution` and
`response` alongside the handshake limits. The `unsupported` verdict has
its own count outside `judged` and `pass`. Probe sets `undeclared_limit`
when the adapter reports a limit absent from its declaration.

[#39]: https://github.com/OpenTLV/opentlv-testlab/issues/39
