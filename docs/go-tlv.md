<!--
SPDX-FileCopyrightText: 2026 Marek Cingel
SPDX-License-Identifier: MIT
-->

# Fixed TLV conformance with go-tlv

The Go adapter declares support for **175 of 282** active Fixed edition 1
checks. Of those, 103 also fall within the Rust selection and 72 exercise
additional configurations. The count uses the handshake schema against
the pinned Corpus and compares check IDs and definition digests with the
[Rust report](evidence/tlv-rs/windows-x64.json).

## What the library observes

The [protocol adapter](../adapters/go-tlv/adapter.py) accepts strict, flat
sequence decode. The tag and length can each occupy one to eight octets.
One byte order must work for both fields. The orders may differ when either
width is one. The multi-octet field then determines the order. When both
widths are one, the adapter uses the tag's order.

The Python process uses the pinned Probe strict JSON reader and protocol
schemas. It verifies the observer's linked Go module version and checksum
at handshake. For each supported request it passes the widths, shared order
and original input bytes to the [Go observer](../adapters/go-tlv/main.go).
The observer calls `CreateDecoder` and `DecodeBytes` once per request,
including empty input. It renders each returned numeric tag with leading
zeroes to at least the configured width. All returned tag digits, element
positions and value bytes remain visible to Probe.

The library's short-header diagnostic maps to `truncated.header`, and its
value-length diagnostic maps to `truncated.value`. The response retains
the library's message. An unexpected error or observer process failure
ends the adapter session with a nonzero exit so Probe can record an
execution error. The limit declaration is incomplete.

## Runtime coverage

On Windows x64 with Go 1.27.5, Probe selected cases 1 through 278. It
judged 173 checks, including all 72 outside the Rust selection. The four
extreme-length cases were excluded from this run. Two of those four meet
the configuration predicate, so their runtime outcome remains unverified.

| Probe result | Checks |
| --- | ---: |
| Matching accepted sequence | 86 |
| Matching rejection with an ancestor reason | 4 |
| Matching rejection with an exact reason | 3 |
| Mismatch | 80 |
| Unsupported configuration | 105 |
| Execution error | 0 |

Probe returned exit code 3 for unresolved mismatches. Of the 72 additional
checks, 36 passed and 36 mismatched. Original reports stay in the local
`build/` directory during [maintainer triage](triage.md).

## Reproduce the protocol checks

From the TestLab root, use Go 1.27.5 and a Python environment containing
the pinned Probe. Check out the Corpus at the commit in
[pins.json](../pins.json) in `build/deps/opentlv-corpus`. The
[Fixed workflow](../.github/workflows/fixed-e2e.yml) includes the checkout
and Python installation commands. In a POSIX shell:

```sh
mkdir -p build
go -C adapters/go-tlv mod download -json github.com/pauloavelar/go-tlv > build/go-tlv-module.json
go -C adapters/go-tlv build -mod=readonly -trimpath -o ../../build/go-tlv-observer .
python tests/go_tlv_adapter.py build/go-tlv-observer build/deps/opentlv-corpus \
  build/go-tlv-module.json build/go-tlv-smoke.json
```

On Windows, give the executable a `.exe` suffix in both commands. The
test checks the module ZIP digest and revision, exchanges requests across
all 256 width/order combinations, verifies the selection counts and checks
a four-case Probe report. That report covers repeated tags, an unsupported
configuration, a header rejection and a value rejection.

To repeat the 278-case local run, use a fresh report filename. In Bash:

```bash
cases=()
for serial in {000001..000278}; do cases+=(--case "fixed.flat.$serial"); done
report=$(mktemp build/go-tlv-ordinary.XXXXXX)
echo "$report"
python -m opentlv_probe run --corpus build/deps/opentlv-corpus --known-defects known-defects.json \
  "${cases[@]}" --report "$report" -- python adapters/go-tlv/adapter.py build/go-tlv-observer
```

## Dependency license

go-tlv v1.1.0 is copyright © 2021 Paulo Avelar and distributed under
the MIT License. Retain the upstream copyright and permission notice
when distributing the linked observer. [Pinned license](https://github.com/pauloavelar/go-tlv/blob/3a2f172ef9ac7d2f91f043a81d1b48fbf803e68d/LICENSE).
