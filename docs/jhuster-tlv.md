<!--
SPDX-FileCopyrightText: 2026 Marek Cingel
SPDX-License-Identifier: MIT
-->

# Fixed TLV keyed lookup with Jhuster/TLV

Two ports of [Jhuster/TLV][tree] run through Probe as lookup-only
implementations. Each supports one request, for four-octet little-endian tags
and lengths:

| Port | Request | Checks with this configuration | Local result |
| --- | --- | ---: | --- |
| Java | Strict lookup of the last occurrence | 12 of 96 | All passed on Linux and Windows x64 |
| C | Lookup of the first occurrence, where the Corpus guarantees valid input | 6 of 68 | All passed on Linux x64 |

These are results of two requests and two implementations. They are never added
up. Strict sequence decoding is unsupported for both, and so is every strict
lookup for C.

Both ports use revision `daf64b6629526ed6b571bfdd226381df6671294e`. The
repository has no tags or releases, so the [pins](../pins.json) give the version
as `unreleased`.

## Eligibility

This is a review of the source against the contracts of the [strict][contract] and
the [valid-input][valid] lookup. It does not depend on the result of any check.

| | Java | C |
| --- | --- | --- |
| Configuration | [`parse`][java] reads the tag and the length with `ByteBuffer.getInt` in little-endian order: four octets each, on every platform | [`tlv_box_parse`][c] reads two native `int` fields: the same layout on the tested little-endian host with a four-octet `int` |
| Repeated tags | `putBytesValue` stores each value with `HashMap.put`, which replaces an earlier one. The view is `last` | [`key_list_add`][list] refuses a key that exists. The first value is kept. The view is `first` |
| Present, empty and absent | `getBytesValue` returns the value, which can be an empty array, or `null` | `tlv_box_get_bytes_ptr` returns a status, the value and its length |
| Rejected input | `parse` reads up to the end of the input and can end in an exception | `tlv_box_parse` always returns a box. It has no result for a rejected input |
| Strict lookup | `last` is supported. `first` and `any` are not declared | Unsupported: [the interface must distinguish a rejection][applicability] |
| Valid-input lookup | Eligible for `last`, but [not declared](#other-ports-and-requests) | `first` is supported. `last` and `any` are not declared. [No rejection is needed][valid-applicability] |
| Strict sequence decode | Unsupported: no interface returns the elements in wire order, and a repeated tag keeps one value | Unsupported: [the iteration loses the order and repeated tags](external-fixed-libraries.md#reproduce-the-jhustertlv-c-observations), and there is no rejection |

`any` is for a lookup that does not specify which occurrence it returns. The
design of each port determines it, so each adapter declares only one view.

An adapter must not validate the input for the library, so TestLab adds no
rejection to the C port. In the valid-input lookup, the Corpus guarantees that
every input is a complete sequence. The C port needs this guarantee: its parser
does not check the length fields against the input.

### Other ports and requests

| Port | Request | Decision |
| --- | --- | --- |
| Java | Valid-input lookup of the last occurrence | Not added. The port is eligible, with 6 checks, `fixed.flat.000769` to `fixed.flat.000774`. They have the same inputs, tags and expected results as the strict checks of 488 to 493, which it passes. The strict lookup is the primary evidence |
| C++ | Valid-input lookup of the last occurrence | Not added. [`Parse`][cpp] reads two network-order `int` fields, and no single-occurrence lookup case has four-octet big-endian tags and lengths. The port has no strict lookup, because `Parse` does not report malformed input. It also calls `htonll` and `ntohll`, which glibc does not define. Reassess it when the Corpus has such cases |
| Android | Strict or valid-input lookup of the last occurrence | Not added. [The parser][android] reads the same fields as Java and replaces repeated tags in a `SparseArray`. It needs the Android SDK and would repeat the checks of the Java port |

The source review found go-tlv eligible for both lookups of the first occurrence.
See [keyed lookup with go-tlv](go-tlv.md#keyed-lookup).

## Results of the Java port

Both local runs, on 2026-12-29, used Temurin 21.0.9+10 and the current
[pins](../pins.json). Their check results are equal:

| Request | Selected | Judged | Passed | Failed | Unsupported | Not applicable | Errors | Result |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| decode strict sequence | 410 | 0 | 0 | 0 | 410 | 0 | 0 | Unsupported: 410 request not declared |
| lookup strict first | 96 | 0 | 0 | 0 | 96 | 0 | 0 | Unsupported: 96 request not declared |
| lookup strict last | 96 | 12 | 12 | 0 | 84 | 0 | 0 | Passed every judged check; not judged: 84 configuration not supported |
| lookup strict any | 96 | 0 | 0 | 0 | 96 | 0 | 0 | Unsupported: 96 request not declared |

The 12 checks are `lookup-last` of `fixed.flat.000488` to `fixed.flat.000499`.
Six inputs are accepted and six are rejected. The rejections match an ancestor of
the expected reason, not the exact reason. Cases 492 and 493 repeat the queried
tag with different values, so they show that the lookup returned the last one. No
lookup shows what else the library stored; see
[claims about repeated tags](request-results.md#claims-about-repeated-tags-and-wire-order).

No check failed, so there is no finding and no known-defect declaration.

## Results of the C port

The local run, on 2027-01-02, used GCC 15.2.0 on Linux x64 and the current
[pins](../pins.json):

| Request | Selected | Judged | Passed | Failed | Unsupported | Not applicable | Errors | Result |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| decode strict sequence | 410 | 0 | 0 | 0 | 410 | 0 | 0 | Unsupported: 410 request not declared |
| lookup strict first | 96 | 0 | 0 | 0 | 96 | 0 | 0 | Unsupported: 96 request not declared |
| lookup strict last | 96 | 0 | 0 | 0 | 96 | 0 | 0 | Unsupported: 96 request not declared |
| lookup strict any | 96 | 0 | 0 | 0 | 96 | 0 | 0 | Unsupported: 96 request not declared |
| lookup valid-input any | 68 | 0 | 0 | 0 | 68 | 0 | 0 | Unsupported: 68 request not declared |
| lookup valid-input first | 68 | 6 | 6 | 0 | 62 | 0 | 0 | Passed every judged check; not judged: 62 configuration not supported |
| lookup valid-input last | 68 | 0 | 0 | 0 | 68 | 0 | 0 | Unsupported: 68 request not declared |

The 6 checks are `lookup-first` of `fixed.flat.000769` to `fixed.flat.000774`.
They cover a present tag, an empty value, an absent tag, the empty input, and two
and three occurrences with different values. All inputs were guaranteed to be
valid. The result therefore says nothing about malformed input, the strict lookup
or sequence decoding, and it does not show that the library handles other input
safely.

No check failed, so there is no finding and no known-defect declaration.

## What the Java adapter observes

The [protocol adapter](../adapters/java/jhuster-tlv/adapter.py) takes the source
ZIP as its argument. At the start of each session it verifies the archive digest
from the pins and compiles the unmodified `Java/TlvBox.java` with the
[observer](../adapters/java/jhuster-tlv/JhusterObserver.java) in a temporary
directory. The handshake therefore always names the source that runs.

For each supported request, the observer calls `TlvBox.parse` on the complete
input and then `getBytesValue` with the queried tag:

| Library result | Observation |
| --- | --- |
| An array, also an empty one | Accepted, with this value |
| `null` | Accepted, and the tag is absent |
| `IndexOutOfBoundsException`, including `ArrayIndexOutOfBoundsException` | Rejected as `truncated`. The exception does not name the incomplete field |
| `NegativeArraySizeException`, for a length above the range of a Java `int` | Rejected without a reason |
| Any other exception or error | The session ends, and Probe records an execution error |

A rejection keeps the exception as `native_code` and `detail`. The adapter does
not check the input, search it or repair a result.

## What the C adapter observes

The [protocol adapter](../adapters/c/jhuster-tlv/adapter.py) verifies the same
archive and compiles the unmodified `tlv_box.c` and `key_list.c` with the
[observer](../adapters/c/jhuster-tlv/observer.c) at the start of each session. It
runs only on Linux, and the observer compiles only for a little-endian host with a
four-octet `int`, because the library reads native `int` fields. Only x86-64 was
tested. The parser reads these fields through pointers that can be unaligned,
which other processors may not allow.

For each supported request, the observer calls `tlv_box_parse` on the complete
input and then `tlv_box_get_bytes_ptr` with the queried tag:

| Library result | Observation |
| --- | --- |
| Status 0, a value and its length, also 0 | Accepted, with this value |
| Another status, which this call returns only if the box does not have the tag | Accepted, and the tag is absent |
| No box, or a crash | The session ends, and Probe records an execution error |

`tlv_box_get_bytes` is not used: it returns the same status for an absent tag and
for a buffer that is too small. The adapter does not check the input, search it or
repair a result, and it never reports a rejection.

## Reproduce the Java run

Use JDK 21 (`java` and `javac` on `PATH`), curl, and the pinned Probe environment
and Corpus checkout of steps 1–3 of the
[clean-checkout instructions](dependencies.md#build-from-a-clean-checkout). From
the TestLab root, in Bash on Linux or Git Bash on Windows:

```sh
set -eu
url=$(python -c 'import json; print(json.load(open("pins.json"))["jhuster_tlv"]["archive"]["url"])')
curl --fail --location "$url" --output build/deps/jhuster-tlv.zip
python tests/jhuster_java_adapter.py build/deps/jhuster-tlv.zip build/deps/opentlv-corpus \
  build/jhuster-java-report.json
```

The [test](../tests/jhuster_java_adapter.py) exercises all 256 combinations of
field widths and orders, the results in the table above, undeclared requests,
malformed records and a changed archive. It then runs the full selection of 698
checks and verifies the report as
[evidence of this run](fixed-execution.md#evidence-of-each-run). The
[`jhuster-java` job](ci.md#fixed-tlv-conformance) does the same on Linux and
retains the report.

## Reproduce the C run

Use little-endian x86-64 Linux with GCC, and the environment and source archive of
the Java run. No JDK is needed. From the TestLab root:

```sh
python tests/jhuster_c_adapter.py build/deps/jhuster-tlv.zip build/deps/opentlv-corpus \
  build/jhuster-c-report.json
```

The [test](../tests/jhuster_c_adapter.py) exercises all 256 combinations of field
widths and orders, present, empty, absent and repeated tags, undeclared requests,
malformed records and a changed archive. It sends the library only complete
inputs. It then selects 902 checks, the 698 of a full run and the 204 of the
three valid-input lookups, and verifies the report as
[evidence of this run](fixed-execution.md#evidence-of-each-run). The
[`jhuster-c` job](ci.md#fixed-tlv-conformance) does the same and retains the
report.

## C port observations

The [direct experiment](external-fixed-libraries.md#reproduce-the-jhustertlv-c-observations)
records the iteration order of the C port and which values it retains. A lookup
check shows only the value that it returned. These observations are not Probe
verdicts and count for no request.

## License

The source headers state LGPL-2.1-or-later. TestLab distributes neither the
library source nor compiled classes; see
[third-party material](licensing.md#third-party-material).

[tree]: https://github.com/Jhuster/TLV/tree/daf64b6629526ed6b571bfdd226381df6671294e
[java]: https://github.com/Jhuster/TLV/blob/daf64b6629526ed6b571bfdd226381df6671294e/Java/TlvBox.java
[c]: https://github.com/Jhuster/TLV/blob/daf64b6629526ed6b571bfdd226381df6671294e/c/tlv_box.c
[list]: https://github.com/Jhuster/TLV/blob/daf64b6629526ed6b571bfdd226381df6671294e/c/key_list.c
[cpp]: https://github.com/Jhuster/TLV/blob/daf64b6629526ed6b571bfdd226381df6671294e/cpp/tlv_box.cpp
[android]: https://github.com/Jhuster/TLV/blob/daf64b6629526ed6b571bfdd226381df6671294e/Android/TlvBox.java
[valid]: https://github.com/OpenTLV/opentlv-corpus/blob/44a0a7e36f51ed8c184e5421658b55aca58b0a82/fixed/valid-input-lookup.md
[valid-applicability]: https://github.com/OpenTLV/opentlv-corpus/blob/44a0a7e36f51ed8c184e5421658b55aca58b0a82/fixed/valid-input-lookup.md#applicability
[contract]: https://github.com/OpenTLV/opentlv-corpus/blob/44a0a7e36f51ed8c184e5421658b55aca58b0a82/fixed/keyed-lookup.md
[applicability]: https://github.com/OpenTLV/opentlv-corpus/blob/44a0a7e36f51ed8c184e5421658b55aca58b0a82/fixed/keyed-lookup.md#applicability
