<!--
SPDX-FileCopyrightText: 2026 Marek Cingel
SPDX-License-Identifier: MIT
-->

# Results of each request

TestLab presents every conformance result for one complete request: the
operation, the strictness and the view. Strict sequence decoding and keyed
lookup are independent results, and so are strict and valid-input requests.
[`scripts/request_results.py`](../scripts/request_results.py) prints them from
an original Probe report:

```sh
python scripts/request_results.py build/fixed-report.json
```

The [evidence check](fixed-execution.md#evidence-of-each-run) prints the same
table for each report that it accepts, and the hosted jobs add it to their run
summary.

## What a result names

- the implementation with its version and revision, and the adapter entry point;
- the Corpus commit and snapshot digest, the platform and the selected cases;
- the format and the rule set, such as `urn:opentlv:corpus:standard:fixed` and
  `flat`;
- the request, such as `lookup`, `strict`, `last`.

The counts come from the groups of the Probe report. The script counts the
checks again and stops if `judged` is not `pass` plus `fail`, if `selected` is
not `judged` plus `unsupported`, `not applicable` and `error`, or if the groups
do not add up to the session. It decides no verdict.

There is no total over several requests and no percentage. The strict decode and
the three strict lookup views always have a row. Any other selected request gets
its own row below them.

## Result column

A request with judged checks shows its failures. A known defect is still a
failure and is named as known. A request without a judged check is neither a pass
nor a failure, and the row gives the recorded cause:

| Result | Meaning |
| --- | --- |
| Passed every judged check | No judged check failed. Checks that were not judged are listed with their causes |
| *n* failed | *n* checks have the verdict `fail`, including known defects |
| Unsupported | The adapter does not declare the request, or it reported every check as unsupported |
| Not applicable | The implementation does not declare a capability that the checks need |
| No evidence, no matching configuration | The request is declared, but no selected check has a configuration of the implementation |
| No evidence, no matching case | The request was selected, but no selected case has a check for it |
| Not selected in this run | The run did not ask for the request, as in a smoke scope. Its support is not stated |
| Error, no judged check | At least one check ended in an error, such as `timeout` or `crashed`, and none was judged. This never means unsupported |
| No judged check | Several of the causes above, without an error |

## Example: a lookup-only implementation

The [Jhuster/TLV Java run](jhuster-tlv.md#results-of-the-java-port) is a real
lookup-only result, for one configuration. The
[C run](jhuster-tlv.md#results-of-the-c-port) shows a valid-input lookup beside the
unsupported strict requests. A synthetic adapter that declares only the strict lookup of the last occurrence,
for every configuration, passes every applicable check at the
[pinned Corpus](dependencies.md):

| Request | Selected | Judged | Passed | Failed | Unsupported | Not applicable | Errors | Result |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| decode strict sequence | 410 | 0 | 0 | 0 | 410 | 0 | 0 | Unsupported: 410 request not declared |
| lookup strict first | 96 | 0 | 0 | 0 | 96 | 0 | 0 | Unsupported: 96 request not declared |
| lookup strict last | 96 | 96 | 96 | 0 | 0 | 0 | 0 | Passed every judged check |
| lookup strict any | 96 | 0 | 0 | 0 | 96 | 0 | 0 | Unsupported: 96 request not declared |

Probe exits 0 here, because at least one check was judged and none failed. A
correct statement is: "At this Corpus commit, the implementation passes all 96
checks of the strict lookup of the last occurrence. Strict sequence decoding is
unsupported." It is not "passes 96 of 698 checks", and it is not Fixed TLV
conformance.

## Claims about repeated tags and wire order

A lookup check observes one returned value, or absence. It does not observe what
else the implementation stored:

| Evidence | Supports | Does not support |
| --- | --- | --- |
| Strict lookup of `first` or `last` passes where the values differ | The lookup returned that occurrence | Other occurrences were kept, or were lost |
| Strict lookup of `any` passes | The lookup returned one of the occurrences | Which occurrence the library prefers |
| Any lookup result | Only the lookup | Sequence decoding, full Fixed TLV conformance, preserved repeated tags, or the order of different tags |
| Strict sequence decode passes on repeated tags | Every occurrence was returned in wire order for that input | Which occurrence a lookup selects |

A direct API experiment or a source review can show more. Cite it on its own, as
for [uttlv](uttlv.md#direct-observation) and
[Jhuster/TLV](external-fixed-libraries.md#reproduce-the-jhustertlv-c-observations),
and never as the result of a check.

The [Corpus reporting guidance][guidance] says that a request without a judged
check is shown as unsupported. TestLab is more exact here: a timeout, a crash or a
selection without a matching case is not shown as unsupported.

[guidance]: https://github.com/OpenTLV/opentlv-corpus/blob/44a0a7e36f51ed8c184e5421658b55aca58b0a82/docs/keyed-lookup-compatibility.md#reporting-lookup-and-decode-separately
