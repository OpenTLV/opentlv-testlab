<!--
SPDX-FileCopyrightText: 2026 Marek Cingel
SPDX-License-Identifier: MIT
-->

# Fixed TLV conformance with go-tlv

The Go adapter declares support for **295 of 410** strict sequence
decode checks of Fixed TLV. Of those, 169 also fall within the
[tlv-rs](tlv-rs.md) selection and 126 exercise additional configurations.
The count is the support decision of the pinned Probe for the handshake.
Eligibility is not a pass count.

## What the library observes

The [protocol adapter](../adapters/go/go-tlv/adapter.py) accepts strict, flat
sequence decode. The tag and length can each occupy one to eight octets.
One byte order must work for both fields. The orders may differ when either
width is one. The multi-octet field then determines the order. When both
widths are one, the adapter uses the tag's order.

The Python process uses the pinned Probe strict JSON reader and protocol
schemas. It verifies the observer's linked Go module version and checksum
at handshake. For each supported request it passes the widths, shared order
and original input bytes to the [Go observer](../adapters/go/go-tlv/main.go).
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

The hosted smoke test selects four reviewed Corpus cases. Three pass and
one has an unsupported configuration. The test verifies the
[identity and scope](fixed-execution.md#evidence-of-each-run) of its Probe
report, and the go-tlv job retains it.

For `fixed.flat.000001`, Fixed TLV defines empty input as an accepted
empty sequence. go-tlv v1.1.0 rejects it with a short-header diagnostic.
The maintainer classified this difference as a compatibility mismatch with
no identified security impact.

## Keyed lookup

The adapter does not declare a keyed lookup. This is an assessment of the source at
the pinned revision. No lookup was run.

[`GetFirstByTag`][nodes] takes the nodes that `DecodeBytes` returned and gives the
first node with the tag, and `false` if there is none. The library selects the
occurrence, so the view is `first`, and an empty value differs from an absent tag.
`DecodeBytes` examines the whole input and returns an error for an incomplete one.

| Request | Eligible | Checks with a supported configuration |
| --- | --- | ---: |
| Strict lookup of the first occurrence | Yes | 77 of 96 |
| Valid-input lookup of the first occurrence | Yes | 50 of 68 |

The strict lookup would be the primary evidence. The
[differences of the decoder](#runtime-coverage) also affect a lookup, and the
[Corpus assessment][assessment] names the valid inputs that it expects to fail.
They are not limits and would stay selected. #121 tracks the
integration.

## Reproduce the protocol checks

From the TestLab root, use Go 1.27.5 and a Python environment containing
the pinned Probe. Check out the Corpus at the commit in
[pins.json](../pins.json) in `build/deps/opentlv-corpus`. The
[Fixed workflow](../.github/workflows/fixed-e2e.yml) includes the checkout
and Python installation commands. In a POSIX shell:

```sh
mkdir -p build
go -C adapters/go/go-tlv mod download -json github.com/pauloavelar/go-tlv > build/go-tlv-module.json
go -C adapters/go/go-tlv build -mod=readonly -trimpath -o ../../../build/go-tlv-observer .
python tests/go_tlv_adapter.py build/go-tlv-observer build/deps/opentlv-corpus \
  build/go-tlv-module.json build/go-tlv-smoke.json
```

On Windows, give the executable a `.exe` suffix in both commands. The
test checks the module ZIP digest and revision, exchanges requests across
all 256 width/order combinations, verifies the selection counts and checks
a four-case Probe report. That report covers repeated tags, an unsupported
configuration, a header rejection and a value rejection.

## Dependency license

go-tlv v1.1.0 is copyright © 2021 Paulo Avelar and distributed under
the MIT License. Retain the upstream copyright and permission notice
when distributing the linked observer. [Pinned license](https://github.com/pauloavelar/go-tlv/blob/3a2f172ef9ac7d2f91f043a81d1b48fbf803e68d/LICENSE).

[nodes]: https://github.com/pauloavelar/go-tlv/blob/3a2f172ef9ac7d2f91f043a81d1b48fbf803e68d/tlv/nodes.go
[assessment]: https://github.com/OpenTLV/opentlv-corpus/blob/44a0a7e36f51ed8c184e5421658b55aca58b0a82/docs/valid-input-lookup-compatibility.md#other-implementations
