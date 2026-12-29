<!--
SPDX-FileCopyrightText: 2026 Marek Cingel
SPDX-License-Identifier: MIT
-->

# Fixed TLV keyed lookup with Jhuster/TLV

The Java port of [Jhuster/TLV][tree] runs through Probe as a lookup-only
implementation. It supports the strict lookup of the last occurrence for one
configuration, which has **12 of the 96** checks of that request. It passed all
12 in local runs on Linux and Windows x64. Strict sequence decoding is
unsupported.

The C port supports neither the strict lookup nor the strict sequence decode, so
it has no adapter and no Probe verdict. Both ports use revision
`daf64b6629526ed6b571bfdd226381df6671294e`. The repository has no tags or
releases, so the [pins](../pins.json) give the version as `unreleased`.

## Eligibility

This is a review of the source against the [lookup contract][contract]. It does
not depend on the result of any check.

| | Java | C |
| --- | --- | --- |
| Configuration | [`parse`][java] reads the tag and the length with `ByteBuffer.getInt` in little-endian order: four octets each, on every platform | [`tlv_box_parse`][c] reads two native `int` fields: the same layout on the tested little-endian host with a four-octet `int` |
| Repeated tags | `putBytesValue` stores each value with `HashMap.put`, which replaces an earlier one. The view is `last` | [`key_list_add`][list] refuses a key that exists. The first value is kept |
| Present, empty and absent | `getBytesValue` returns the value, which can be an empty array, or `null` | `tlv_box_get_bytes_ptr` returns a status, the value and its length |
| Rejected input | `parse` reads up to the end of the input and can end in an exception | `tlv_box_parse` always returns a box. It has no result for a rejected input |
| Strict lookup | `last` is supported. `first` and `any` are not declared | Unsupported: [the interface must distinguish a rejection][applicability] |
| Strict sequence decode | Unsupported: no interface returns the elements in wire order, and a repeated tag keeps one value | Unsupported: [the iteration loses the order and repeated tags](external-fixed-libraries.md#reproduce-the-jhustertlv-c-observations), and there is no rejection |

`any` is for a lookup that does not specify which occurrence it returns. The Java
design determines it, so the adapter declares only `last`.

An adapter must not validate the input for the library, so TestLab adds no
rejection to the C port. A lookup where the Corpus guarantees complete input is a
different request, and #94 covers it.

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

## What the adapter observes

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

## C port observations

The [direct experiment](external-fixed-libraries.md#reproduce-the-jhustertlv-c-observations)
records the iteration order and the retained first value of the C port. No Corpus
check covers them. They are not Probe verdicts and count for no request.

## License

The source headers state LGPL-2.1-or-later. TestLab distributes neither the
library source nor compiled classes; see
[third-party material](licensing.md#third-party-material).

[tree]: https://github.com/Jhuster/TLV/tree/daf64b6629526ed6b571bfdd226381df6671294e
[java]: https://github.com/Jhuster/TLV/blob/daf64b6629526ed6b571bfdd226381df6671294e/Java/TlvBox.java
[c]: https://github.com/Jhuster/TLV/blob/daf64b6629526ed6b571bfdd226381df6671294e/c/tlv_box.c
[list]: https://github.com/Jhuster/TLV/blob/daf64b6629526ed6b571bfdd226381df6671294e/c/key_list.c
[contract]: https://github.com/OpenTLV/opentlv-corpus/blob/44a0a7e36f51ed8c184e5421658b55aca58b0a82/fixed/keyed-lookup.md
[applicability]: https://github.com/OpenTLV/opentlv-corpus/blob/44a0a7e36f51ed8c184e5421658b55aca58b0a82/fixed/keyed-lookup.md#applicability
