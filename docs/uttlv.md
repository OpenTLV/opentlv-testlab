<!--
SPDX-FileCopyrightText: 2026 Marek Cingel
SPDX-License-Identifier: MIT
-->

# Python uttlv 0.7.1

The pinned Fixed Corpus requests strict sequence decoding in all 282 checks.
Sixty checks fit uttlv's documented field widths and shared byte order.
The API keeps a single value per integer key, so **zero checks are eligible
for Probe**. Selecting only samples with unique tags would make eligibility
depend on the input. The [configuration counts](external-fixed-libraries.md#contract-and-selection)
describe the selection. TestLab records the direct experiment without an
adapter, Probe verdict or known-defect declaration.

## Direct observations

Each row uses a fresh `uttlv.TLV` with the case's explicit tag width, length
width and byte order. The observer calls `parse_array` once. When it returns,
the observer iterates the object and looks up each value by key. The table
renders keys in hex. The [recorded output](evidence/uttlv/observations.json)
keeps the integer keys in iteration order, value octets, return values and
exception messages. CPython 3.11.9 on Windows x64 and a Linux run under WSL
reproduced the same record.

| Fixed case | Input feature | Direct API observation |
| --- | --- | --- |
| 1 | Empty input | Raised `AttributeError`, requiring at least 2 bytes. |
| 2 | Single element | Returned `True`, with `2a=a1b2c3`. |
| 4 | Tag order `10, 10, 20, 10` | Returned `True`, with `10=dd` then `20=cc`. The last value for key `10` occupies its first iteration position. |
| 5 | One element with an empty value | Returned `True` with no keys. |
| 6 | Empty values at the beginning and end | Returned `True`, with an empty value at key `01` and `02=eeff`. The final key `03` was absent. |
| 14 | Complete element followed by a tag without a length | Returned `True`, with only `10=ab`. |
| 15 | Partial initial length field | Raised `AttributeError`, requiring at least 6 bytes. |
| 16 | Short value after a complete element | Returned `True`, with `10=ab` and `30=cd` although the second length declares two octets. |

## Reproduce the observations

From the TestLab root, use Git and CPython 3.11 with pip. Download the wheel
and fetch the Corpus once. An existing clone containing the pinned commit
also works.

```sh
python -m pip download --only-binary=:all: --no-deps --dest build uttlv==0.7.1
git clone --no-checkout https://github.com/OpenTLV/opentlv-corpus.git build/deps/opentlv-corpus
```

Replay offline on Linux or Windows using the same command:

```sh
python -I -S tests/uttlv_direct.py --wheel-dir build --corpus build/deps/opentlv-corpus
```

The [observer](../tests/uttlv_direct.py) verifies the wheel SHA-256 from
[pins.json](../pins.json) before importing it. It reads sample inputs and
configuration from the pinned Git object and prints the current observations.
Exit status zero means they reproduce the retained record. The wheel's
distribution metadata identifies version 0.7.1, while its module-level
`__version__` string reads `0.7.0`. The wheel declares no runtime dependencies.
See the [PyPI release](https://pypi.org/project/uttlv/0.7.1/), the
[reviewed source](https://github.com/ustropo/uttlv/tree/40a7d1b5e1b264f36610e3c3e32f91042fe4dc80)
and the [dependency license](licensing.md#third-party-material).
