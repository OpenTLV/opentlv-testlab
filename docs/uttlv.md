<!--
SPDX-FileCopyrightText: 2026 Marek Cingel
SPDX-License-Identifier: MIT
-->

# Fixed TLV keyed lookup with Python uttlv

Python uttlv 0.7.1 runs through Probe as a lookup-only implementation. The adapter
declares the strict lookup of the last occurrence for **66 of the 96** checks of
that request. This count is the support decision of the pinned Probe for the
handshake, not a pass count. Strict sequence decoding is unsupported.

## Eligibility

This is a review of the [pinned source][source] against the
[lookup contract][contract]. It does not depend on the result of any check.

| Aspect | Basis | Declaration |
| --- | --- | --- |
| Interface | `parse_array` raises an exception for input that it refuses. Reading an absent key raises `KeyError`. A value, an absence and a rejection can be [told apart][applicability] | Strict lookup is supported |
| Repeated tags | `parse_array` stores each value under its integer tag with `__setitem__`, which replaces an earlier value in a dictionary | The view is `last`. `first` and `any` are not declared |
| Field widths | `tag_size` and an explicit `len_size` give the widths. The [selection review](external-fixed-libraries.md#other-libraries) covers 1 to 4 octets | Tag and length widths 1 to 4 |
| Byte order | One `endian` setting applies to both fields. A one-octet field has no order | Both fields have the same order, or one of them has one octet |
| Tag numbers | `check_key` refuses a key above 65535 with a `TypeError`, although the format permits the tag | The limit `tag-number` |
| Strict sequence decode | The dictionary keeps one value for a repeated tag | Unsupported |

`any` is for a lookup that does not specify which occurrence it returns. The
dictionary determines it, so the adapter declares only `last`.

The 66 checks have 42 expected acceptances and 24 expected rejections. Ten of their
inputs contain a complete header with a tag above 65535, so the limit applies:
`fixed.flat.000470`, `000488` to `000490`, `000492`, `000493`, `000495` and `000497` to
`000499`. Such a check is unsupported, neither a pass nor a failure. The list of
limits is declared as incomplete.

## Runtime coverage

The hosted smoke test selects six reviewed Corpus cases:

| Case | Input | `last` lookup |
| --- | --- | --- |
| `fixed.flat.000004` | Decode of repeated tags | No lookup check. The decode is unsupported |
| `fixed.flat.000411` | Present tag among three elements | Pass, value `aa` |
| `fixed.flat.000425` | Little-endian tag of two octets and length of three | Pass, value `c4c5` |
| `fixed.flat.000453` | One element with another tag | Pass, absent |
| `fixed.flat.000460` | Repeated tag with different values | Pass, the last value `cd` |
| `fixed.flat.000471` | Incomplete length field in the first header | Pass, `truncated.header` is an ancestor of the expected `truncated.header.length` |

The [results of each request](request-results.md) stay separate:

| Request | Selected | Judged | Passed | Failed | Unsupported | Not applicable | Errors | Result |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| decode strict sequence | 1 | 0 | 0 | 0 | 1 | 0 | 0 | Unsupported: 1 request not declared |
| lookup strict first | 5 | 0 | 0 | 0 | 5 | 0 | 0 | Unsupported: 5 request not declared |
| lookup strict last | 5 | 5 | 5 | 0 | 0 | 0 | 0 | Passed every judged check |
| lookup strict any | 5 | 0 | 0 | 0 | 5 | 0 | 0 | Unsupported: 5 request not declared |

The smoke scope is not a complete conformance run of the 66 eligible checks, and
TestLab claims no result for the others. Observations outside it go through
[triage](triage.md) before anything about them is published.

## What the adapter observes

The [protocol adapter](../adapters/python/uttlv/adapter.py) takes the wheel as its
argument. At the start of each session it verifies the digest from the pins and
imports the library from the wheel. For each supported request it creates a new
`uttlv.TLV` with the widths and the byte order, calls `parse_array` once on the
complete input, and reads the queried tag as an integer key:

| Library result | Observation |
| --- | --- |
| A value, also an empty one | Accepted, with this value |
| `KeyError` from the key access | Accepted, and the tag is absent |
| `AttributeError`, `Data must be at least … bytes long` | Rejected as `truncated.header`. The message does not name the incomplete field |
| `TypeError`, `Invalid key format.` | Unsupported, with the limit `tag-number` |
| Any other exception | The session ends, and Probe records an execution error |

A rejection keeps the exception type as `native_code` and its message as `detail`.
The adapter does not check the input, search it or repair a result.

## Direct observation

Four direct API calls were recorded [in TestLab 0.2.0][direct]. Corpus checks now
cover the behavior that three of them sampled:

| Sampled behavior | Now covered by |
| --- | --- |
| Single element | `fixed.flat.000453/lookup-last`. The returned value of a present tag is covered by `fixed.flat.000411/lookup-last` |
| Repeated tags, value | `fixed.flat.000460/lookup-last` |
| Repeated tags, iteration order of the keys | No lookup check observes the order, so it stays a direct observation |
| Empty input | `fixed.flat.000415/lookup-last` and `fixed.flat.000491/lookup-last`, outside the smoke scope |
| Incomplete first header | `fixed.flat.000471/lookup-last` |

For `fixed.flat.000004`, with the tag order `10, 10, 20, 10`, iterating the object
gives the keys `10` and `20`. The last value `dd` of key `10` keeps its first
position. The [recorded output](evidence/uttlv/observations.json) is not a Probe
verdict and counts for no request.

## Reproduce the runs

Use Python 3.11 with pip, and the pinned Probe environment and Corpus checkout of
steps 1–3 of the [clean-checkout instructions](dependencies.md#build-from-a-clean-checkout).
From the TestLab root, on Linux or Windows:

```sh
python -m pip download --only-binary=:all: --no-deps --dest build uttlv==0.7.1
python tests/uttlv_adapter.py build/uttlv-0.7.1-py3-none-any.whl build/deps/opentlv-corpus build/uttlv-smoke.json
python -I -S tests/uttlv_direct.py --wheel-dir build --corpus build/deps/opentlv-corpus
```

The [adapter test](../tests/uttlv_adapter.py) exercises all 256 combinations of
field widths and orders, the results in the table above, undeclared requests,
malformed records and a changed wheel. It checks the eligible coverage, runs the
smoke scope and verifies the report as
[evidence of this run](fixed-execution.md#evidence-of-each-run). The
[direct replay](../tests/uttlv_direct.py) compares the key iteration with its
record, which keeps the Corpus commit of its first run. The
[`uttlv` job](ci.md#fixed-tlv-conformance) does both on Linux.

The wheel's distribution metadata identifies version 0.7.1, while its module-level
`__version__` string reads `0.7.0`. It declares no runtime dependencies. See the
[PyPI release](https://pypi.org/project/uttlv/0.7.1/) and the
[dependency license](licensing.md#third-party-material).

[source]: https://github.com/ustropo/uttlv/blob/40a7d1b5e1b264f36610e3c3e32f91042fe4dc80/uttlv/tlv.py
[contract]: https://github.com/OpenTLV/opentlv-corpus/blob/44a0a7e36f51ed8c184e5421658b55aca58b0a82/fixed/keyed-lookup.md
[applicability]: https://github.com/OpenTLV/opentlv-corpus/blob/44a0a7e36f51ed8c184e5421658b55aca58b0a82/fixed/keyed-lookup.md#applicability
[direct]: https://github.com/OpenTLV/opentlv-testlab/blob/v0.2.0/docs/uttlv.md#direct-observations
