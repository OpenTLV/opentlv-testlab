<!--
SPDX-FileCopyrightText: 2026 Marek Cingel
SPDX-License-Identifier: MIT
-->

# Integration dependencies and native build

This document records the language and build method of the native OpenTLV
adapter, the pinned revisions of OpenTLV, OpenTLV Probe, and the OpenTLV
Corpus, and how a contributor checks and uses them from a clean checkout.
[`pins.json`](../pins.json) is the machine-readable source of every pin;
the build and the [compatibility check](#compatibility-check) read it.

The [root CMake project](../CMakeLists.txt) has two parts. The
[native support](../libs/opentlv-support/CMakeLists.txt) builds the pinned OpenTLV
library once, generates the version and revision constants for the handshake,
and builds the shared Probe session. The
[OpenTLV adapter](../adapters/cpp/opentlv/CMakeLists.txt) builds the
`opentlv-adapter` executable from `adapters/cpp/opentlv/src/reader.cpp`, which
makes every call to the C++ Reader. To add another executable, see
[native OpenTLV adapters](#native-opentlv-adapters).

The [tlv-rs adapter](tlv-rs.md) builds with Cargo. Its lockfile pins the
crate archives and transitive dependencies for both x64 platforms.

The [tlv-codec adapter](tlv-codec.md) builds with Cargo for 64-bit
targets. Its lockfile pins the crate archive and transitive dependencies.

The [go-tlv adapter](go-tlv.md) builds a Go observer with a pinned module
and uses the installed Probe package to read and validate protocol records.

The [Jhuster/TLV Java adapter](jhuster-tlv.md) compiles the digest-verified
source with JDK 21 at the start of each session and also uses the installed
Probe package.

The [Jhuster/TLV C adapter](jhuster-tlv.md) compiles the same verified archive with
GCC at the start of each session and also uses the installed Probe package.

The [uttlv adapter](uttlv.md) imports the library from the hash-verified Python
wheel, which needs no installation, and also uses the installed Probe package.

## Native language and build method

| Aspect | Decision |
| --- | --- |
| Language | ISO C++17 for the shared support and the C++ Reader. An adapter can also be ISO C99. Compiler extensions are off |
| Library API | The public C++17 headers of OpenTLV, such as `<opentlv/tlv.hpp>`; the adapter links the `OpenTLV::core` and `OpenTLV::io` targets |
| JSON | A strict JSON Lines reader and writer for the protocol records, maintained in [`libs/json/`](../libs/json/); no third-party library |
| Build system | CMake 3.24 or newer |
| OpenTLV source | The pinned release archive, downloaded at configure time and verified against its SHA-256 digest |
| Reference platform | Ubuntu 24.04 x64 with GCC and G++ 13, the hosted runner of the integration job |

- **One dependency.** OpenTLV is the only library that the adapter builds
  against. The protocol needs only objects, arrays, strings, booleans, and
  integers. `libs/json/` parses them under the strict rules of the
  [protocol records][records], such as unique member names and the integer
  range. The [adapter checks](#check-the-adapter) exercise it against the pinned
  [example transcripts](#probe-contracts).
- **OpenTLV build.** The native support reads the archive URL and
  digest from `pins.json` and declares the archive with `FetchContent`
  and `URL_HASH SHA256=<digest>`. CMake stops the configure step when the
  downloaded file has another digest. OpenTLV is built as a static library
  in the same build tree, with its tests and benchmarks off, as they are
  by default. No package manager and no installed copy of OpenTLV is used.
- **Offline builds.** Set `OPENTLV_ARCHIVE` to the path of a local release
  archive at configure time. CMake verifies the same digest. A build uses
  either the release or the candidate of the
  [candidate comparison](fixed-execution.md#reproduce-the-candidate-comparison),
  and refuses both archives together.
- **Identity.** Each build writes `generated/build-info.hpp` in the build
  directory. It records the OpenTLV version and commit from `pins.json`.
  The adapter revision is the full commit SHA of a clean TestLab checkout.
  For a dirty checkout or a source tree without Git metadata the constant
  is empty and the adapter omits the optional handshake revision.
- **Platforms.** The reference platform matches the reference row of the
  OpenTLV [compiler matrix][opentlv matrix]. Other toolchains that OpenTLV
  tests, such as Clang 18 and MSVC v143, are expected to work but are not
  verified by TestLab. Known implementation limits can depend on the
  target: on a 32-bit target, a native buffer size has four bytes. The
  adapter declares the limits of the target it is built for.

The Python environment that runs Probe is a separate tool environment. The
adapter contains no Python, and TestLab adds no Python test framework.

## Pins

| Dependency | Pin | Reviewed source |
| --- | --- | --- |
| [OpenTLV] | Version `0.2.0`, signed tag `v0.2.0`, commit `63cde84f5b7f7f45785e29eff58e30c5bb7caf4c`; source archive `opentlv-0.2.0-source.tar.gz` with SHA-256 `269747c15f694d8d5150bea1ac5c12ac25d1e98317f52f9a2eea2070c0db4f28` | The [v0.2.0 release][opentlv release]; the digest matches its `SHA256SUMS` |
| [OpenTLV Probe] | Commit `45acf36b596d3ef0c4b5e8357dbc1f8d72c0750f`, package version `0.1.0`, protocol version `2`, report version `5`, known-defect contract version `2` | The merge of OpenTLV/opentlv-probe#104. Its source equals `b5349febe0e3ea05a9d6ae0d383b33e5fb4ef1f4`, the revision that the Probe [upgrade guide] names |
| [OpenTLV Corpus] | Commit `44a0a7e36f51ed8c184e5421658b55aca58b0a82`, snapshot SHA-256 `2e30ad1ce2bd0596019718ac2a226f7b674182c43242f9c25e91e9e0e2cdae5f`, registry schema `urn:opentlv:corpus:schema:registry`, format `urn:opentlv:corpus:standard:fixed` | The [Corpus migration guide] and the [Fixed TLV coverage][corpus audit] |

- **OpenTLV.** The release workflow of OpenTLV signs the tag, publishes the
  archive with its `SHA256SUMS`, and records a build provenance attestation
  for it. [Verify a downloaded release][opentlv verify] describes how to
  check the archive, the tag signature, and the attestation independently.
- **Corpus.** The snapshot has 1,173 active conformance cases with 1,596
  checks for 14 requests. A full TestLab run selects 698 of them: the 410 checks
  of the request `decode`, `strict`, `sequence`, with 317 accepted and 93
  rejected inputs, and 96 checks of each strict `lookup` view. The
  [baseline](pre-migration-baseline.md#old-and-new-checks) reconciles the
  decode checks with the 282 checks of the previous pin.
- **One set.** Use the Probe and Corpus pins only together. Neither reads
  the edition-based files or protocol 1, and TestLab has no fallback. For
  a run with the previous pins, use the TestLab tag `v0.2.0`. The
  [migration guide](migration-0.3.0.md) compares both sets.

### Probe contracts

The adapter protocol, the report contract, and the known-defect
declaration contract all come from the pinned Probe revision. `pins.json`
records the SHA-256 digest of each file below and the identity of each
schema.

| File at the Probe revision | Identity | Content |
| --- | --- | --- |
| `docs/adapter-protocol.md` | Protocol version `2` | The [wire specification][wire] |
| `src/opentlv_probe/protocol/schemas/adapter-hello-2.schema.json` | `urn:opentlv:probe:schema:adapter-hello:2` | Hello record |
| `src/opentlv_probe/protocol/schemas/adapter-handshake-2.schema.json` | `urn:opentlv:probe:schema:adapter-handshake:2` | Handshake record |
| `src/opentlv_probe/protocol/schemas/adapter-request-2.schema.json` | `urn:opentlv:probe:schema:adapter-request:2` | Request record |
| `src/opentlv_probe/protocol/schemas/adapter-response-2.schema.json` | `urn:opentlv:probe:schema:adapter-response:2` | Response record |
| `src/opentlv_probe/protocol/transcripts/2/` | None | The `decode` and `limits` example sessions, four files |
| `src/opentlv_probe/protocol/examples/asymmetric-widths.json` | None | A handshake that supports more widths for decoding than for encoding |
| `docs/report.md` | Report schema `5` | The [report specification][report] |
| `src/opentlv_probe/report/schemas/report-5.schema.json` | `urn:opentlv:probe:schema:report:5` | Report schema with known-defect declarations |
| `docs/known-defects.md` | Known-defect contract `2` | The [known-defect declaration contract][known-defect contract] |
| `src/opentlv_probe/declarations/schemas/known-defects-2.schema.json` | `urn:opentlv:probe:schema:known-defects:2` | Schema of [`known-defects.json`](known-defects.md) |

Probe validates every adapter record and its own report with the schemas
of the installed package. The compatibility check verifies that the
installed package carries the pinned schemas and transcripts, so the
adapter, the runner, the report checks of [#23], and the
[known-defect declarations](known-defects.md) use one set of contracts.
Probe writes report version 5 by default, and TestLab pins only that
version.

## Compatibility check

[`cmake/check-pins.cmake`](../cmake/check-pins.cmake) compares the
dependencies with `pins.json`. Run it from the repository root in CMake
script mode, with any of these inputs:

```sh
cmake -D PROBE_DIR=<dir> -D PROBE_PACKAGE_DIR=<dir> -D CORPUS_DIR=<dir> -D OPENTLV_ARCHIVE=<file> -P cmake/check-pins.cmake
```

| Input | Checks |
| --- | --- |
| None | Verify commit and digest formats, the OpenTLV tag and archive URL, the complete set of Probe contracts and schema identities for the selected versions, and Corpus identities without a number |
| `PROBE_DIR`, a Probe checkout | It is the root of a Git checkout at the pinned commit with no tracked or untracked changes. The package version, the digest of every contract file, the identity of every schema, the protocol version of the handshake schema, and the document identity that the report and known-defect schemas require match the pins |
| `PROBE_PACKAGE_DIR`, the installed `opentlv_probe` directory | The digests and identities of the installed schemas and transcripts match the pins, and no schema of another protocol version is present. With `PROBE_DIR`, every installed file equals the checkout, because the package version is the same before and after protocol 2 |
| `CORPUS_DIR`, a Corpus checkout | It is the root of a Git checkout at the pinned commit with no tracked or untracked changes. Its registry has the pinned schema identity and registers the pinned format. `schemas/` has exactly the four pinned files |
| `OPENTLV_ARCHIVE`, a downloaded source archive | Its SHA-256 digest matches the pin |

The check lists the inputs it examined. It reports every unexpected
revision, digest, or identity with the expected and the found value, and
then exits with a nonzero status. A run with only some inputs checks only
those; the listed inputs show what was covered. The
[dependency test](../tests/dependency_checks.py) runs the check and Probe on
old and mixed inputs and requires a useful message for each. An untracked file fails
the check because Probe would load it, for example an extra case file in
the Corpus.

## Build from a clean checkout

Prerequisites:

- Git, and network access to GitHub and PyPI.
- CMake 3.24 or newer, and a C99 compiler and a C++17 compiler, such as
  GCC and G++ 13 on the reference platform.
- CPython 3.11 to 3.14 with `pip` and `venv` for Probe.

Run these commands from the root of a TestLab clone in a POSIX shell, such
as Bash on Linux or Git Bash on Windows. `build/` is ignored by Git, so the
whole procedure leaves the checkout clean.

1. Fetch the pinned Probe and Corpus revisions:

   ```sh
   git clone --no-checkout https://github.com/OpenTLV/opentlv-probe.git build/deps/opentlv-probe
   git -C build/deps/opentlv-probe switch --detach 45acf36b596d3ef0c4b5e8357dbc1f8d72c0750f
   git clone --no-checkout https://github.com/OpenTLV/opentlv-corpus.git build/deps/opentlv-corpus
   git -C build/deps/opentlv-corpus switch --detach 44a0a7e36f51ed8c184e5421658b55aca58b0a82
   ```

2. Install Probe into its own virtual environment, separate from the
   contributor tools in `.venv/`. Probe's hash-locked
   `requirements-test.txt` at the pinned revision fixes its build backend
   and runtime dependencies. On Windows, activate the environment with
   `. build/probe-venv/Scripts/activate`.

   ```sh
   python -m venv build/probe-venv
   . build/probe-venv/bin/activate
   python -m pip install --require-hashes --only-binary=:all: -r build/deps/opentlv-probe/requirements-test.txt
   python -m pip install --no-deps --no-build-isolation ./build/deps/opentlv-probe
   python -m pip check
   opentlv-probe --version
   ```

   The last command prints `opentlv-probe 0.1.0`.

3. Run the compatibility check on both checkouts and the installed
   package:

   ```sh
   probe_package=$(python -I -c "import opentlv_probe, os; print(os.path.dirname(opentlv_probe.__file__))")
   cmake -D PROBE_DIR=build/deps/opentlv-probe -D CORPUS_DIR=build/deps/opentlv-corpus -D PROBE_PACKAGE_DIR="$probe_package" -P cmake/check-pins.cmake
   ```

   It ends with `All pin checks passed`.

4. Configure and build the native project:

   ```sh
   cmake -S . -B build/adapter -DCMAKE_BUILD_TYPE=Release
   cmake --build build/adapter --config Release
   ```

   This downloads and verifies the OpenTLV release archive. For a build
   with an existing download, add
   `-DOPENTLV_ARCHIVE=/absolute/path/to/opentlv-0.2.0-source.tar.gz` to
   the configure command. The build produces the static libraries,
   `build/adapter/generated/build-info.hpp`, and the `opentlv-adapter`
   executable.

Continue with the [Fixed TLV execution](fixed-execution.md) to run the
adapter on the pinned Corpus snapshot and inspect the resulting report.

## Native OpenTLV adapters

Each executable is a separate adapter with its own OpenTLV calls, identity and
Probe session. The [native support](../libs/opentlv-support/) has the parts that do
not depend on the tested API:

| Part | File in `libs/opentlv-support/` |
| --- | --- |
| Download, pin verification and build of OpenTLV, once for each build | `cmake/opentlv.cmake` |
| Library and adapter revisions | `cmake/write-build-info.cmake` |
| Field configurations and octets in records | `src/fixed.cpp` |
| JSON Lines session, handshake and request checks | `src/session.cpp` |
| Interface for C99 and C++17 adapters | `include/testlab/adapter.h` |

The records are read and written by `libs/json/`. This library does not depend on
OpenTLV, so a C++ adapter of another library can link the target `testlab-json`
and include `<testlab/json.hpp>`.

The support never calls an OpenTLV API and has no expected results. It writes
the result that the adapter chooses.

To add an executable:

1. Write its source in `adapters/c/opentlv/src/` or
   `adapters/cpp/opentlv/src/`. Fill a `testlab_adapter` with a unique name,
   the version, the [supported requests](development.md#declare-support) and all
   known limits, and return `testlab_run(&adapter)` from `main`.
2. Give each supported request an observer. It receives the field
   configuration and the input octets, calls the API under test, adds each
   element with `testlab_add_element`, and ends with exactly one call of
   `testlab_accept`, `testlab_reject`, `testlab_unsupported` or `testlab_fail`.
   An observer must not throw an exception.
3. Register the target in the `CMakeLists.txt` of its directory. Add a new
   directory to the root `CMakeLists.txt`.

   ```cmake
   testlab_add_adapter(<target> SOURCES src/<file> LIBRARIES OpenTLV::io OpenTLV::core)
   ```

   The executable is written to the top of the build directory. C sources
   compile as C99 and C++ sources as C++17.
4. Follow the remaining steps for [every adapter](development.md#add-an-adapter).

Use a new executable for another API path. Do not add an option or a condition
to an existing one.

A declared request covers every Fixed configuration, and the session reads the
input of a sequence decode only. It refuses to start with any other
declaration. An adapter for lookup or encoding must first extend
`testlab_request` and the results with the input and observation of that request.

`tests/native-support/support_test.c` is a C99 client with scripted results.
To check the support, configure with `-DTESTLAB_SUPPORT_TEST=ON`, build, and run
this command with the Probe environment active:

```sh
python tests/native_support.py build/adapter/testlab-support-test
```

## Check the adapter

With the Probe environment active, run the following command from the
repository root. For a multi-configuration generator, use the executable
from the `Release` directory.

```sh
python tests/adapter.py build/adapter/opentlv-adapter build/deps/opentlv-probe/src/opentlv_probe/protocol build/deps/opentlv-corpus
```

The check replays both pinned transcript inputs against the real reader
and validates the messages with the four pinned schemas. It checks all
256 combinations of widths and byte orders, empty input, repeated tags,
full-width tags, and rejection after a complete prefix.

It also checks the [declared support](development.md#declare-support). The
adapter must refuse the 13 other requests of the Corpus, a numbered format,
and a request with an expectation or a check ID.

The handshake identifies `opentlv-adapter` version `0.1.0-dev` and the
pinned OpenTLV library. Its complete limit list declares
`native-input-size`, the maximum buffer size representable by the
reader's `size_t` on this target. This bounds the supplied input buffer.
Even a full-width declared length larger than the available value yields
the reader's truncation diagnostic. Allocation and unexpected library
errors end the process with a diagnostic on standard error.

The adapter advances an `opentlv::reader` to the end of the input before
emitting an accepted sequence. It formats the reader's opaque tag bytes
in most-significant-octet-first order and copies values in wire order.
On truncation it returns only the outcome and the reason derived from the
reader's diagnostic field.

## Update a pin

Dependabot does not update `pins.json`. Update one dependency per pull
request:

1. Review the upstream changes since the current pin: the OpenTLV release
   notes and changelog, the Probe changelog and every change to the
   protocol or report contracts, or the Corpus cases and lifecycle events.
   For OpenTLV, [verify the release][opentlv verify] before using it.
2. Change the pin in `pins.json`. For Probe, list every contract file of
   the selected protocol and report versions.
3. Run the compatibility check against the new revision. Each mismatch
   names the value found; review every changed digest or identity against
   the upstream changes before copying it into `pins.json`.
4. Update the tables and commands in this document, and the
   [changelog](../CHANGELOG.md).
5. Build the adapter and run the integration from a clean checkout. A
   new protocol or report version needs a matching adapter or report check
   change in the same pull request.

## Limitations

- The [hosted build](ci.md#fixed-tlv-conformance) checks the pins and
  builds on the Ubuntu reference platform.
- The compatibility check covers build inputs. The
  [local report validation](fixed-execution.md#verify-the-report) uses
  the verified schema from the Probe checkout.
- The Python interpreter, `pip`, and `venv` come from the contributor's
  system. Probe's lock is the file at the pinned Probe revision, not a
  TestLab file.
- The build downloads the OpenTLV archive from GitHub at configure time,
  unless a local copy is given.
- The pins make the build inputs reproducible: the same TestLab revision
  builds the same sources. Compiled bytes depend on the toolchain, and
  TestLab does not check that two builds are identical.

[#23]: https://github.com/OpenTLV/opentlv-testlab/issues/23
[upgrade guide]: https://github.com/OpenTLV/opentlv-probe/blob/45acf36b596d3ef0c4b5e8357dbc1f8d72c0750f/docs/release-scoped-upgrade.md
[Corpus migration guide]: https://github.com/OpenTLV/opentlv-corpus/blob/44a0a7e36f51ed8c184e5421658b55aca58b0a82/docs/migration-0.3.0.md
[OpenTLV]: https://github.com/OpenTLV/opentlv
[OpenTLV Probe]: https://github.com/OpenTLV/opentlv-probe
[OpenTLV Corpus]: https://github.com/OpenTLV/opentlv-corpus
[opentlv release]: https://github.com/OpenTLV/opentlv/releases/tag/v0.2.0
[opentlv verify]: https://github.com/OpenTLV/opentlv/blob/v0.2.0/docs/release-artifacts.md#verify-a-downloaded-release
[opentlv matrix]: https://github.com/OpenTLV/opentlv/blob/v0.2.0/docs/testing.md#compiler-and-architecture-matrix
[wire]: https://github.com/OpenTLV/opentlv-probe/blob/45acf36b596d3ef0c4b5e8357dbc1f8d72c0750f/docs/adapter-protocol.md
[report]: https://github.com/OpenTLV/opentlv-probe/blob/45acf36b596d3ef0c4b5e8357dbc1f8d72c0750f/docs/report.md
[records]: https://github.com/OpenTLV/opentlv-probe/blob/45acf36b596d3ef0c4b5e8357dbc1f8d72c0750f/docs/adapter-protocol.md#records
[known-defect contract]: https://github.com/OpenTLV/opentlv-probe/blob/45acf36b596d3ef0c4b5e8357dbc1f8d72c0750f/docs/known-defects.md
[corpus audit]: https://github.com/OpenTLV/opentlv-corpus/blob/44a0a7e36f51ed8c184e5421658b55aca58b0a82/docs/fixed-coverage.md#final-dataset
