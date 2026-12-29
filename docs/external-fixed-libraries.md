<!--
SPDX-FileCopyrightText: 2026 Marek Cingel
SPDX-License-Identifier: MIT
-->

# External libraries for Fixed TLV differential testing

## Decision

**TestLab selected the C port of Jhuster/TLV first** to exercise how TestLab
records a real library's supported configurations and operation limits.
On 2026-12-21, [Jhuster/TLV][jh-meta] had 200 GitHub stars, [uttlv][py-meta]
29, [go-tlv][go-meta] 23 and [tlv-rs][rust-meta] 0. Its C decoder matched
the single Corpus input for its native layout on x86-64 Linux. A separate
valid input showed that its keyed result loses element order and repeated
tags. Record strict sequence decode as unsupported. [Exploratory evidence](#exploratory-evidence).

**Rust's `tlv-rs` provides broader conformance testing through Probe.**
It preserves repeated tags and leading zeroes. A direct run matched all
140 expected element sequences and rejected all 14 malformed inputs within
its 154 eligible checks. The [adapter runs and reproduction instructions](tlv-rs.md)
record the Probe results on Linux and Windows x64.

The [go-tlv adapter](go-tlv.md) selects 175 checks, including 72 outside
the Rust selection. The [uttlv experiment](uttlv.md) shows that its keyed
API loses repeated tags, leaving zero eligible strict-sequence checks.

The [tlv-codec adapter](tlv-codec.md) selects 51 checks, including 16
outside the Rust selection. Its built-in types fix the tag widths at 1, 2
and 4 octets and read multi-octet fields big-endian. Its sequence
iterator rejects empty values.

## Contract and selection

The evaluation uses the Corpus and Probe pins of TestLab 0.2.0, so its counts
refer to 282 checks. The adapter pages give the counts at the current pins.
Each active assertion requests strict decoding of a complete flat sequence.
A successful observation must preserve element order, repeated tags, empty
values and all value octets. Tags are lowercase hexadecimal in most-significant
octet order, exactly twice the configured tag width in characters. The Corpus
includes 268 expected acceptances and 14 expected rejections. An empty input
is a valid empty sequence. [Fixed edition 1][fixed] and [dataset coverage][coverage].

The table counts checks by their **configuration and request** before
execution. Select a check when both widths are supported and the order
predicate below holds. For a shared-order API, one order works when the two
orders agree or either field is one octet wide. Use the multi-octet field's
order in the latter case. Count each Corpus spelling once, including both
spellings of one-octet fields. No predicate examines the input or expectation.

| Candidate and selection | Initial (1–18) | Matrix (19–274) | Boundary (275–282) | Total / 282 | Expected accept / reject |
| --- | ---: | ---: | ---: | ---: | ---: |
| Jhuster/TLV, all ports combined, before operation filtering | 0 | 2 | 0 | 2 | 2 / 0 |
| tlv-rs, tag 1–8, length 1, 2, 4 or 8, either order per field | 18 | 128 | 8 | 154 | 140 / 14 |
| go-tlv, both widths 1–8, shared order | 15 | 158 | 2 | 175 | 166 / 9 |
| tlv-codec, tag 1, 2 or 4, length 1–8, big-endian multi-octet fields | 13 | 36 | 2 | 51 | 43 / 8 |
| uttlv, documented widths 1–4, shared order, before operation filtering | 14 | 46 | 0 | 60 | 53 / 7 |

The Jhuster/TLV and Python rows measure format overlap only. Each would
advertise zero strict-sequence checks because its result loses repeated
elements. Jhuster/TLV's two checks are the union across ports. Each port
matches only one configuration on a given 32-bit-`int` host. For Rust and Go, a different
observation within a declared configuration belongs in the comparison.
Probe records execution errors separately. It scores rejection reasons
separately from the accept/reject verdict and permits an absent reason.
[Adapter protocol][protocol] and [report semantics][report].

## Upstream versions and integration cost

| Library | Source and license | Dependencies, maintenance and portability |
| --- | --- | --- |
| Jhuster/TLV | Commit `daf64b6629526ed6b571bfdd226381df6671294e`. The source headers specify LGPL-2.1-or-later. [Source tree and license][jh-tree], [C header][jh-header]. | Unarchived, last reported push October 2022. The C port uses the C library. C++ uses the standard library and platform networking headers. Java uses the JDK, and the Android port uses the Android SDK. Pin and identify the port as well as the revision. [Repository metadata][jh-meta]. |
| Rust `tlv-rs` 0.3.0 | Commit `6025be27a44034b04328d2ed4f9d7fd1ad00e22d`, MIT OR Apache-2.0. [Raw decoder][rust-src], [manifest and license choice][rust-manifest], [crate release][rust-release]. | Published June 2025. Rust 2021 crate with `scroll`, `heapless` and `no-panic`. The adapter needs Cargo and dispatch for 32 tag/length type pairs. Verify on 64-bit Linux and Windows. A length that cannot convert to the host's `usize` is an implementation limit on narrower targets. |
| Go `pauloavelar/go-tlv` v1.1.0 | Commit `3a2f172ef9ac7d2f91f043a81d1b48fbf803e68d`, MIT. [Decoder][go-src], [integer conversion][go-padding], [module and license][go-tree]. | Tagged January 2023. The module declares Go 1.16 and uses Testify for tests. The decoder uses Go standard library and module-internal packages. A standalone executable needs one Go build, standard JSON support and no C linkage. Retest on each target word size. |
| Rust `tlv-codec` 0.2.3 | Archive SHA-256 `e5e9b864741e2d262612049c230bac9b5395cd32b912ae1e29fb9ef33ecb8ee4`. VCS metadata names commit `4e77a33a4781585519c0d5f6a44c32a325f1a822` from a dirty tree. MIT OR Apache-2.0 in the manifest, with no license text or copyright notice. [Crate release][codec-release]. | Published July 2026; three releases within two days and none later by 2026-12-28. The declared repository was not publicly available. No runtime dependencies. The adapter needs Cargo, dispatch for 24 tag/length type pairs and a 64-bit target. See [tlv-codec](tlv-codec.md). |
| Python `uttlv` 0.7.1 | Commit `40a7d1b5e1b264f36610e3c3e32f91042fe4dc80`, MIT. [Parser and iterator][py-src], [project documentation][py-readme], [wheel metadata][py-release]. | Released March 2024. The universal Python 3 wheel declares Python 3.7 to below 4 and no runtime dependencies. It fits an isolated Python environment on Linux or Windows. The result model prevents a faithful adapter. |

The other three upstream repositories were unarchived at review. Their last reported
pushes were June 2025 (Rust), June 2023 (Go) and November 2024 (Python).
These dates describe upstream activity at review time. [Rust repository
metadata][rust-meta], [Go repository metadata][go-meta], [Python repository
metadata][py-meta].

The release artifacts used for inspection have the following SHA-256 digests.

| Release artifact | SHA-256 |
| --- | --- |
| [Jhuster/TLV source ZIP at the reviewed commit][jh-archive] | `2040c23ed8c0a782e3c3ef931b4ff2f5f3511ec0f1e211204a7598e20d764a34` |
| [tlv-rs 0.3.0 crate][rust-archive] | `d6997294e7285bc4160c9bb47b49e120dec31b53143a7dc247392baa1d9d244d` |
| [go-tlv v1.1.0 module ZIP][go-archive] | `96b47e2e008d7e593eba805de368ef74dd43f42ba5dc56368ee1dbda96a7d99e` |
| [tlv-codec 0.2.3 crate][codec-archive] | `e5e9b864741e2d262612049c230bac9b5395cd32b912ae1e29fb9ef33ecb8ee4` |
| [uttlv 0.7.1 py3-none-any wheel][py-release] | `0729452afa2de5531e1d624c382ac44c72c6aecb1de1acd249a1bed74aafc72c` |

## Capability and operation matrix

### Jhuster/TLV

| Port | Header and matching case | Ordered elements and rejection reasons |
| --- | --- | --- |
| C | Two native `int` fields. On the tested little-endian host both were four octets, matching case 130. | List insertion places each new key at the head and refuses a repeated key. Parsing retains the first value. The parse API returns a box with no field-specific rejection status. [Parser][jh-c], [key list][jh-list]. |
| C++ | Two network-order fields on a four-octet `int` build, matching case 127. | `GetTLVList` enumerates map keys in sorted order. A repeated key replaces its earlier value. `Parse` returns a boolean. [C++ decoder][jh-cpp]. |
| Java and Android | Two four-octet little-endian integers, matching case 130. | Java stores values in a `HashMap`, Android in a `SparseArray`. Repeated keys replace previous values. The parse APIs expose no field-specific rejection code. [Java decoder][jh-java], [Android decoder][jh-android]. |

All four ports fix their field widths and byte orders. A four-octet numeric
tag can be rendered as eight hex digits, including leading zeroes. The two
matching Corpus cases each contain one complete element. Empty sequences,
empty values, malformed inputs and wide numeric boundaries have no matching
case at this pin. Reconstructing wire order or missing occurrences from
the input would require a second parser.

### Other libraries

| Fixed edition 1 capability | tlv-rs 0.3.0 | go-tlv v1.1.0 | uttlv 0.7.1 |
| --- | --- | --- | --- |
| Tag and length widths | Native `[u8; N]` tag for N = 1–8. Native unsigned lengths of 1, 2, 4 or 8 octets. Other length widths unsupported by these types. | Constructor accepts every pair of widths from 1–8. | Explicit `tag_size` and `len_size` from 1–4 documented. The key setter also limits tag numbers to 65535. Wider fields are outside the evaluated API. |
| Independent orders and leading zeroes | Read the length in its configured order. Render the returned tag array forward for BE and reversed for LE. Every tag octet is available. | One order for both numbers. Format the returned unsigned tag to its configured width. Source review found the conversion prepends padding even for short LE fields, so results in the advertised LE mode can disagree with Fixed. | One `endian` for both fields. A returned integer key can be zero-padded to the tag width. Independent multi-octet orders are unsupported. |
| Complete flat sequence, empty input, repeats and empty values | Advance the library cursor until the input ends. Empty input takes zero calls. Each returned element has its own tag and value slice. | `DecodeBytes` returns ordered nodes and preserves repeats and empty values. It calls `DecodeSingle` even for empty input, predicting rejection of case 1. | `parse_array` writes to a dictionary. Repeats overwrite earlier values. Empty input raises an exception and a final empty element can disappear. |
| Incomplete header, value or suffix | Stop at the first decoder error and discard any partial sequence. The bounds error can identify truncation broadly. It does not name the failing field. | Short headers and short values have different diagnostic text. The header message covers both tag and length truncation. These messages have no exported typed codes. [Error constructors][go-errors]. | A short initial header can raise `AttributeError`. A trailing fragment can be skipped and a short value can be returned as present. No reliable strict rejection or leaf reason. |
| Wide unsigned boundaries | Raw tags retain all eight octets. Eight-octet lengths use `u64` and a checked conversion to `usize`. | Eight-octet fields have unsigned storage. Extreme-length behavior is unverified at runtime. The decoder uses a native `int` in its length check. | Eight-octet configurations are outside the documented range. |

Only strict sequence decode is in the pinned selection. Encoding, nested TLV
and typed-value helpers contribute no eligible checks. The Go entries
describe the pinned API. The [runtime coverage](go-tlv.md#runtime-coverage)
documents the hosted smoke test and empty-sequence behavior.

## Exploratory evidence

### Reproduce the Jhuster/TLV C observations

On x86-64 Linux with GCC 15.2.0 and Python 3.14.4, the C port's `tlv_box_parse` and
`key_list_foreach` returned tag `00123456` and value `0000ff0200ff` for
case 130. A separate valid sequence supplied tags 2, 1, 2 with four-byte
ASCII values `aaaa`, `bbbb`, `cccc`. Iteration returned 1/`bbbb`, then
2/`aaaa`. The [retained stdout](evidence/jhuster-c/observations.txt) lists
the results in the library's iteration order. Each line below a subject
name contains the eight-digit tag and the value octets in hexadecimal.
Strict sequence decode is unsupported, with zero eligible Probe checks.
This direct run produces no Probe verdict or known-defect declaration.

From the TestLab root on little-endian x86-64 Linux, use GCC, Git, curl
and Python 3. The [pins](../pins.json) identify the source ZIP by revision
and SHA-256 and the Corpus by commit. For a fresh checkout:

```sh
set -eu
mkdir -p build/deps
git clone --no-checkout https://github.com/OpenTLV/opentlv-corpus.git build/deps/opentlv-corpus
url=$(python3 -c 'import json; print(json.load(open("pins.json"))["jhuster_tlv"]["archive"]["url"])')
curl --fail --location "$url" --output build/deps/jhuster-tlv.zip
```

With these two inputs present, repeat the experiment offline. Save each run
to a fresh file so that a differing observation remains available for review.

```sh
set -eu
output=$(mktemp build/jhuster-observations.XXXXXX)
echo "$output"
python3 tests/jhuster_direct.py --archive build/deps/jhuster-tlv.zip \
  --corpus build/deps/opentlv-corpus > "$output"
cat "$output"
```

The [driver](../tests/jhuster_direct.py) verifies the archive digest before
compilation and reads the case from the pinned Git object. It builds the
unmodified C sources with `-std=gnu11 -Wno-error=implicit-function-declaration`
because the parser calls a helper before its declaration. Only the two input
byte arrays go into the [observer](../tests/jhuster_direct.c). The driver
emits the observer's stdout, compares case 130 with the Corpus expectation
and checks the complete output byte for byte against the retained run.
Exit status zero means both observations reproduced. Licensing details are in
[third-party material](licensing.md#third-party-material).

### Reproduce the Jhuster/TLV Java observations

The Java experiment uses the same source ZIP, Corpus commit and input bytes
as the C experiment above. The driver compiles the unmodified
[Java/TlvBox.java][jh-java] at `daf64b6629526ed6b571bfdd226381df6671294e`.
The [Java observer](../tests/JhusterObserver.java) calls `TlvBox.parse` once
per input. The public API exposes `getBytesValue(tag)` for known keys and
has no element iterator. The order of the lookup lines is the observer's
query order.

| Input | Java, Temurin 21.0.9+10 on Windows x64 | C, GCC 15.2 on Linux x86-64 |
| --- | --- | --- |
| `fixed.flat.000130`, four-octet little-endian tag and length | Looking up `00123456` returned `0000ff0200ff`, matching the Corpus value. | Iteration returned `00123456` with the same six value octets. |
| Tags 2, 1, 2 with values `aaaa`, `bbbb`, `cccc` | Looking up tag 2 returned `cccc` and tag 1 returned `bbbb`. The last value for tag 2 survived. | Iteration returned 1/`bbbb`, then 2/`aaaa`. The first value survived. |

The [Java stdout](evidence/jhuster-java/observations.txt) records both
lookups. The parser stores values in a `HashMap` and replaces a repeated
key, so only the last value for tag 2 remains reachable.

One of the 282 pinned checks fits Java's header layout. All 282 request
strict sequence decoding, including the ability to preserve repeated
elements in wire order. Java supports keyed lookup, leaving **zero eligible
Probe checks**. The direct observations supply no strict-sequence verdict.

From the TestLab root, use the ZIP and Corpus checkout obtained in the
[C download steps](#reproduce-the-jhustertlv-c-observations). With JDK 21
(`java` and `javac` on PATH), Git and Python 3, replay offline:

```sh
python3 tests/jhuster_direct.py --port java --archive build/deps/jhuster-tlv.zip \
  --corpus build/deps/opentlv-corpus
```

The driver verifies the archive digest before compilation, reads the input
from the pinned Git object and prints the observer's stdout. It compares
the single lookup with the Corpus expectation and the full output with
the retained Java run. A difference exits with an error.

### Rust and Python observations

On x86-64 Linux, a local Rust 1.88.0 program used `tlv-rs = "=0.3.0"` and
`scroll = "=0.13.0"` (default features disabled for scroll). For each of the
154 eligible subjects it selected `N` from the tag width and an unsigned
length type from the length width. It passed only input and configuration
to the decoder. A separate comparison read the saved observations and the
pinned expectations. This was a direct library run, outside Probe.

To reproduce the read for a two-octet tag and two-octet length, the following
is the loop body for one element. Start the cursor at zero, call while it is
less than the input size and stop on the first error. Use each call's updated
cursor for the next element. The library reads both fields and bounds the
value slice. The only byte reversal operates on the tag it returned.
[RawTLV implementation][rust-src] and [scroll field readers][scroll-src].

```rust
use scroll::{Endian, Pread};
use tlv_rs::raw_tlv::RawTLV;

fn read_element<'a>(
    input: &'a [u8],
    cursor: &mut usize,
    tag_is_little: bool,
    length_order: Endian,
) -> Result<([u8; 2], &'a [u8]), scroll::Error> {
    let node: RawTLV<[u8; 2], u16> = input.gread_with(cursor, length_order)?;
    let mut tag = node.tlv_type;
    if tag_is_little {
        tag.reverse();
    }
    Ok((tag, node.slice))
}
```

| Rust observation | Result against the pinned cases |
| --- | --- |
| 140 acceptances | All element arrays matched, including every tag digit and value octet. Case 4 kept all four elements in order. Opposite orders in cases 8 and 9 both yielded tag `1234`. Case 275 retained four eight-octet tags, including zero and the maximum unsigned tag. |
| 14 rejections | Every truncation, including the incomplete suffixes and all four extreme lengths, returned `scroll::Error::TooBig`. Its size and available-byte counts do not identify a field. For these raw types, map this bounds error to the registered ancestor `truncated`. That yields zero exact leaf reasons even though all rejection outcomes agree. |

On Windows with CPython 3.11.9, each Python sample used a fresh
`TLV(tag_size=..., len_size=..., endian="big")`, called `parse_array` on
the case octets and read each key and its byte value from the TLV instance
after a successful call. Case 2 preserved tag `2a` and value
`a1b2c3`. Case 4 exposed only `10/dd` and `20/cc`. Case 1 raised
`AttributeError`, case 5 returned success with no elements and case 16
returned success with two elements despite the incomplete value. Rebuilding
their missing elements or validating their wire lengths inside an adapter
would substitute adapter behavior for the library observation. [Parser][py-src].

## Follow-up integration tasks

1. Exercise mismatch triage, known-defect declarations and failing CI
   outcomes with TestLab's [synthetic findings workflow](findings-workflow.md).
   For a real discrepancy on a supported operation, retain the observation
   and establish whether the adapter or library owns the behavior. Follow
   the [upstream reporting process](reporting.md) for a confirmed external
   defect. The C port's one-value-per-tag API is a capability limit.
2. Use the [triage process](triage.md) to review new observations.

[fixed]: https://github.com/OpenTLV/opentlv-corpus/blob/ec448c7021138d6cb1159bcf07990ad88a4dead6/fixed/README.md
[jh-tree]: https://github.com/Jhuster/TLV/tree/daf64b6629526ed6b571bfdd226381df6671294e
[jh-meta]: https://api.github.com/repos/Jhuster/TLV
[jh-archive]: https://codeload.github.com/Jhuster/TLV/zip/daf64b6629526ed6b571bfdd226381df6671294e
[jh-header]: https://github.com/Jhuster/TLV/blob/daf64b6629526ed6b571bfdd226381df6671294e/c/tlv_box.h
[jh-c]: https://github.com/Jhuster/TLV/blob/daf64b6629526ed6b571bfdd226381df6671294e/c/tlv_box.c
[jh-list]: https://github.com/Jhuster/TLV/blob/daf64b6629526ed6b571bfdd226381df6671294e/c/key_list.c
[jh-cpp]: https://github.com/Jhuster/TLV/blob/daf64b6629526ed6b571bfdd226381df6671294e/cpp/tlv_box.cpp
[jh-java]: https://github.com/Jhuster/TLV/blob/daf64b6629526ed6b571bfdd226381df6671294e/Java/TlvBox.java
[jh-android]: https://github.com/Jhuster/TLV/blob/daf64b6629526ed6b571bfdd226381df6671294e/Android/TlvBox.java
[coverage]: https://github.com/OpenTLV/opentlv-corpus/blob/ec448c7021138d6cb1159bcf07990ad88a4dead6/docs/fixed-coverage.md
[protocol]: https://github.com/OpenTLV/opentlv-probe/blob/e216e60f4790777e44b1ae5d013dd9c90da312bf/docs/adapter-protocol.md
[report]: https://github.com/OpenTLV/opentlv-probe/blob/e216e60f4790777e44b1ae5d013dd9c90da312bf/docs/report.md
[rust-src]: https://github.com/Frostie314159/tlv-rs/blob/6025be27a44034b04328d2ed4f9d7fd1ad00e22d/src/raw_tlv.rs
[rust-manifest]: https://github.com/Frostie314159/tlv-rs/blob/6025be27a44034b04328d2ed4f9d7fd1ad00e22d/Cargo.toml
[rust-release]: https://crates.io/api/v1/crates/tlv-rs/0.3.0
[rust-archive]: https://static.crates.io/crates/tlv-rs/tlv-rs-0.3.0.crate
[codec-release]: https://crates.io/api/v1/crates/tlv-codec/0.2.3
[codec-archive]: https://static.crates.io/crates/tlv-codec/tlv-codec-0.2.3.crate
[scroll-src]: https://docs.rs/crate/scroll/0.13.0/source/src/ctx.rs
[go-src]: https://github.com/pauloavelar/go-tlv/blob/3a2f172ef9ac7d2f91f043a81d1b48fbf803e68d/tlv/decoder.go
[go-padding]: https://github.com/pauloavelar/go-tlv/blob/3a2f172ef9ac7d2f91f043a81d1b48fbf803e68d/tlv/internal/utils/padding.go
[go-tree]: https://github.com/pauloavelar/go-tlv/tree/3a2f172ef9ac7d2f91f043a81d1b48fbf803e68d
[go-errors]: https://github.com/pauloavelar/go-tlv/blob/3a2f172ef9ac7d2f91f043a81d1b48fbf803e68d/tlv/internal/errors/errors.go
[go-archive]: https://proxy.golang.org/github.com/pauloavelar/go-tlv/@v/v1.1.0.zip
[py-src]: https://github.com/ustropo/uttlv/blob/40a7d1b5e1b264f36610e3c3e32f91042fe4dc80/uttlv/tlv.py
[py-readme]: https://github.com/ustropo/uttlv/tree/40a7d1b5e1b264f36610e3c3e32f91042fe4dc80
[py-release]: https://pypi.org/pypi/uttlv/0.7.1/json
[rust-meta]: https://api.github.com/repos/Frostie314159/tlv-rs
[go-meta]: https://api.github.com/repos/pauloavelar/go-tlv
[py-meta]: https://api.github.com/repos/ustropo/uttlv
