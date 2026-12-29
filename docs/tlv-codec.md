<!--
SPDX-FileCopyrightText: 2026 Marek Cingel
SPDX-License-Identifier: MIT
-->

# Fixed TLV conformance with tlv-codec

The tlv-codec adapter declares support for **101 of 410** strict
sequence decode checks of Fixed TLV. Of those, 61 also fall within the
[tlv-rs](tlv-rs.md) selection and 40 exercise length widths 3, 5, 6 and 7.
The count is the support decision of the pinned Probe for the handshake.
Eligibility is not a pass count.

## Upstream and pins

| Item | Value |
| --- | --- |
| Crate | [tlv-codec 0.2.3][crate], published to crates.io on 2026-07-17. Versions 0.1.0 and 0.1.2 were published the day before. No later version existed on 2026-12-28 |
| Archive | [Crate archive][archive], SHA-256 `e5e9b864741e2d262612049c230bac9b5395cd32b912ae1e29fb9ef33ecb8ee4` |
| Source revision | The crate's VCS metadata names commit `4e77a33a4781585519c0d5f6a44c32a325f1a822` and marks the working tree as dirty. The declared repository, `https://github.com/alazycat/tlv-codec`, was not publicly available on 2026-12-28 |
| Reported revision | `sha256:e5e9b864741e2d262612049c230bac9b5395cd32b912ae1e29fb9ef33ecb8ee4`, the archive digest, because no public clean commit identifies the published source |
| License | `MIT OR Apache-2.0` in the crate manifest; see [dependency license](#dependency-license) |
| Dependencies | None at runtime. The adapter uses the default `std` feature |

The [pins](../pins.json) record the version, archive digest, reported
revision and the VCS metadata as published. The
[Cargo lockfile](../adapters/rust/tlv-codec/Cargo.lock) pins the crate and all
transitive adapter crates by version and checksum. 0.2.3 is the first
release whose sequence iterator accepts a fixed-width length codec.

## What the library observes

tlv-codec provides fixed tag types for one, two and four octets
(`Tag1`, `Tag2`, `Tag4`). `Tag2` and `Tag4` are big-endian. `FixedLen<N>`
reads an N-octet big-endian length. The handshake declares strict, flat
sequence decode for those tag widths and for length widths 1–8 in
big-endian order. A one-octet field reads the same in either byte order,
so both spellings are accepted for it. Probe excludes every other
configuration before assigning a request ID. The adapter targets 64-bit
platforms only.

The [decoder](../adapters/rust/tlv-codec/src/decode.rs) selects the built-in
tag type and `FixedLen<N>`, then collects `TlvIter::with_codec` over the
original input. The adapter implements no tag, length or sequence parsing.
Each returned tag number is rendered at its full width. Each value comes
directly from the returned slice. Empty input yields an empty sequence.

The first iterator error discards the partial sequence:

| tlv-codec error | Reported rejection |
| --- | --- |
| `DecodeError::HeaderTruncated` | `truncated.header`. The error does not distinguish a short tag from a short length |
| `DecodeError::ValueTruncated` | `truncated.value` |
| `DecodeError::EmptyValue` | A rejection without a reason; see [compatibility mismatch](#compatibility-mismatch) |

Each response keeps the native error name and its message. Any other
decoder error ends the adapter session with a nonzero exit, and Probe
records an execution error.

## Runtime coverage

The public smoke test selects four reviewed Corpus cases. It is not a
complete conformance validation of the 101 eligible checks.

| Case | Configuration | Result |
| --- | --- | --- |
| `fixed.flat.000004` | Tag 1, length 1 | Pass, repeated tags in wire order |
| `fixed.flat.000008` | Tag 2 little-endian, length 2 | Unsupported configuration |
| `fixed.flat.000012` | Tag 4, length 1 | Pass, `truncated.header` is an ancestor of the expected `truncated.header.tag` |
| `fixed.flat.000016` | Tag 1, length 1 | Pass, `truncated.value` matches exactly |

Linux x64 (WSL, Python 3.14.4) and Windows x64 (Python 3.11.9) produced
this result locally with Rust 1.88.0 and the pinned Probe and Corpus.
The [CI matrix](ci.md#fixed-tlv-conformance) runs the same test on both
platforms and retains a fresh smoke report per host.

### Compatibility mismatch

Fixed TLV accepts zero-length values. `TlvIter` returns
`DecodeError::EmptyValue` for them, and the upstream test suite asserts that
behavior. At the pins of TestLab 0.2.0, the three eligible checks with an
empty value were rejected. The current Corpus adds a fourth,
`fixed.flat.000313/decode`, which has no recorded run:

| Check | Input | Expected elements |
| --- | --- | --- |
| `fixed.flat.000005/decode` | `abcd0000` | `abcd` with an empty value |
| `fixed.flat.000006/decode` | `01000202eeff0300` | `01` empty, `02` `eeff`, `03` empty |
| `fixed.flat.000007/decode` | `1001aa00002001bb` | `10` `aa`, `00` empty, `20` `bb` |

tlv-rs accepts all three. The maintainer classified this difference as a
compatibility mismatch with no identified security impact. The protocol
test checks the rejection directly. The smoke scope excludes these checks
so that the documented mismatch does not fail each run.

## Reproduce the protocol checks

Use an x64 Rust 1.88.0 toolchain and a native linker. From the TestLab
root, follow steps 1–3 of the [clean-checkout instructions](dependencies.md#build-from-a-clean-checkout)
to fetch and verify the Corpus and install the pinned Probe. With the
Probe environment active, run the following in Bash on Linux or Git Bash
on Windows.

```sh
set -eu
case "$(uname -s)" in
  Linux) suffix='' ;;
  MINGW*|MSYS*) suffix=.exe ;;
esac
out=build/tlv-codec
manifest=adapters/rust/tlv-codec/Cargo.toml
cargo +1.88.0 build --release --locked --manifest-path "$manifest" --target-dir "$out"
cargo +1.88.0 metadata --locked --offline --format-version 1 --manifest-path "$manifest" > "$out/cargo-metadata.json"
python tests/tlv_codec_adapter.py "./$out/release/tlv-codec-adapter$suffix" build/deps/opentlv-corpus \
  "$out/cargo-metadata.json" "$out/smoke.json"
```

The [test](../tests/tlv_codec_adapter.py) checks the crate version, archive
digest and VCS metadata against the pins. It exchanges requests across all
256 width/order combinations and checks header, value and empty-value
rejections, undeclared rule sets and requests, malformed negotiation and
recovery after a bad request. It then verifies the selection counts and
runs the four-case Probe smoke scope.

## Dependency license

tlv-codec 0.2.3 declares `MIT OR Apache-2.0` in its manifest. The crate
contains no license text and no copyright notice. TestLab does not copy
the crate's sources and does not distribute the crate or the adapter
executable. Cargo downloads the crate by checksum at build time, and the
CI artifacts contain only the smoke report, toolchain identity, lockfile,
pins and declarations. Do not distribute the adapter executable until the upstream
provides the license text and copyright notice that redistribution
requires under either license.

[crate]: https://crates.io/api/v1/crates/tlv-codec/0.2.3
[archive]: https://static.crates.io/crates/tlv-codec/tlv-codec-0.2.3.crate
