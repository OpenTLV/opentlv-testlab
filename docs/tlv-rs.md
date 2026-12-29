<!--
SPDX-FileCopyrightText: 2026 Marek Cingel
SPDX-License-Identifier: MIT
-->

# Fixed TLV conformance with tlv-rs

The adapter declares support for **226 of 410** strict sequence decode checks
of Fixed TLV with flat rules. Local runs at the current [pins](../pins.json)
on Linux and Windows x64 passed all 226 with 173 accepted sequences and 53
rejections. The capability list is empty. Every tag width from 1 through 8 is supported. Probe
excluded all checks with length widths 3, 5, 6 or 7 before assigning a
request ID. Both byte orders are supported independently for each field.

## Retained reports

These reports belong to the pins of TestLab 0.2.0 and stay unchanged. They
cover the 282 checks of that Corpus. The
[baseline](pre-migration-baseline.md) maps them to the current digests.

| Original Probe report | Accepted sequences | Rejections matching an ancestor | Unsupported configurations | Failures | Execution errors |
| --- | ---: | ---: | ---: | ---: | ---: |
| [Linux x64](evidence/tlv-rs/linux-x64.json) | 140 | 14 | 128 | 0 | 0 |
| [Windows x64](evidence/tlv-rs/windows-x64.json) | 140 | 14 | 128 | 0 | 0 |

Both runs used Rust 1.88.0 and Probe 0.1.0, with Python 3.14.4 on Linux
(WSL) and Python 3.11.9 on Windows. They were compared with the
[native reader report](evidence/fixed-candidate/reader-report.json) by check
ID and definition digest. All 140 accepted
element arrays agree, including order, repeated tags, leading zeroes and
empty values. All 14 rejection outcomes agree. The native reader reported
14 exact reasons and tlv-rs reported 14 ancestor reasons. Both Probe runs
exited successfully with zero unresolved or known findings.

## What the adapter observes

The [Cargo lockfile](../adapters/rust/tlv-rs/Cargo.lock) pins tlv-rs 0.3.0
and all transitive crates by version and checksum. The published crate's
VCS metadata identifies commit `6025be27a44034b04328d2ed4f9d7fd1ad00e22d`.
The [pins](../pins.json) record its archive digest and this revision.
Upstream provides the crate under MIT OR Apache-2.0. [Upstream manifest](https://github.com/Frostie314159/tlv-rs/blob/6025be27a44034b04328d2ed4f9d7fd1ad00e22d/Cargo.toml).

The [decoder](../adapters/rust/tlv-rs/src/decode.rs) selects a fixed tag array
and a native unsigned length type, then calls `gread_with` for each
`RawTLV` until the library cursor reaches the end. Each returned tag is
rendered at full width, reversing its octets for little-endian tags.
The value comes directly from the returned slice. Empty input yields an
empty sequence.

A `scroll::Error::TooBig` discards the partial sequence. The adapter returns
`truncated` and preserves the native diagnostic, including the requested
and available sizes. This error cannot distinguish a short tag, length or
value. An unrepresentable native length is a host limit. An unexpected
decoder error terminates the adapter and Probe records an execution error.

## Reproduce the runs

Use an x64 Rust 1.88.0 toolchain and a native linker. From the TestLab
root, follow steps 1–3 of the [clean-checkout instructions](dependencies.md#build-from-a-clean-checkout)
to fetch and verify the Corpus and install the pinned Probe. With the
Probe environment active, run the following in Bash on Linux or Git Bash
on Windows.

```sh
set -eu
case "$(uname -s)" in
  Linux) platform=linux; suffix='' ;;
  MINGW*|MSYS*) platform=windows; suffix=.exe ;;
esac
out="build/tlv-rs/$platform"
mkdir -p "$out"
manifest=adapters/rust/tlv-rs/Cargo.toml
cargo +1.88.0 build --release --locked --manifest-path "$manifest" --target-dir "$out"
cargo +1.88.0 metadata --locked --offline --format-version 1 --manifest-path "$manifest" > "$out/metadata.json"
adapter="./$out/release/tlv-rs-adapter$suffix"
python tests/adapter.py --tlv-rs "$adapter" build/deps/opentlv-probe/src/opentlv_probe/protocol build/deps/opentlv-corpus
fixed='--request urn:opentlv:corpus:standard:fixed flat'
requests="$fixed decode strict sequence $fixed lookup strict first $fixed lookup strict last $fixed lookup strict any"
python -m opentlv_probe run --corpus build/deps/opentlv-corpus $requests --known-defects known-defects.json \
  --report "$out/report.json" -- "$adapter"
python tests/tlv_rs_evidence.py "$out/report.json" --cargo-metadata "$out/metadata.json"
```

The protocol test exercises both pinned transcripts, all 256 combinations
of field widths and orders, malformed negotiation, undeclared requests,
incomplete suffixes and recovery after a bad request. The
[evidence check](../tests/tlv_rs_evidence.py) verifies the
[identity and scope of the run](fixed-execution.md#evidence-of-each-run), with
the 410 decode checks and each excluded configuration. The 288 selected
strict lookup checks are unsupported, because the adapter declares only the
decode. It
compares the 282 baseline checks with the native reader report and the other
128 with the Corpus expectations.
The [CI jobs](ci.md#fixed-tlv-conformance) retain a fresh report per host.
