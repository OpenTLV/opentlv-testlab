<!--
SPDX-FileCopyrightText: 2026 Marek Cingel
SPDX-License-Identifier: MIT
-->

# Licensing metadata

This repository follows the [REUSE Specification 3.3]. Every file states its
copyright holders and license as SPDX tags, and `reuse lint` rejects files
without them. The organization [licensing policy] defines the shared
attribution rules; this page applies them to OpenTLV/opentlv-testlab.

## License

The repository is distributed under the MIT License. `LICENSE` holds the
license notice. `LICENSES/MIT.txt` holds the same text under its SPDX
identifier, as the REUSE Specification requires. Keep the two files
identical.

## File headers

Every file that supports comments carries an SPDX header in its own comment
syntax, followed by a blank line:

```text
# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT
```

Markdown files use an HTML comment, which GitHub does not render:

```markdown
<!--
SPDX-FileCopyrightText: 2026 Marek Cingel
SPDX-License-Identifier: MIT
-->
```

- Name the actual author or rights holder and the year of the contribution.
  Do not copy the example's name or year onto someone else's work.
- Keep shebang lines and encoding declarations first, with the header
  directly after them.
- When editing a file, keep its existing copyright lines. Add your own
  `SPDX-FileCopyrightText` line for a substantial contribution.
- Contributors keep the copyright in their contributions. An MIT
  contribution does not assign copyright to another person or to the
  OpenTLV organization.

## Files without comment syntax

JSON has no comment syntax, so JSON files cannot carry a header. Binary
files, such as TLV-encoded samples, cannot carry one either. `REUSE.toml`
covers such files, such as the `.pymarkdown` configuration, and files that a
tool regenerates completely, such as the uv-generated `requirements-*.txt`
locks. It lists each file by its exact path.

For a new file without comment syntax, either add its exact path to a
`REUSE.toml` annotation that names its actual holders, or add a
`<file>.license` sidecar that contains the SPDX tags. Do not add glob
patterns to `REUSE.toml`. A pattern would attribute files to the listed
holders before anyone has written them, and new files without metadata
would pass the check. When someone else substantially changes a listed
file, move the path to its own annotation that lists every holder.

The REUSE Specification exempts `LICENSE`, the texts under `LICENSES/`,
`REUSE.toml`, and `.license` sidecars. Files that Git ignores are not
checked.

## Third-party material

The [Fixed candidate reports](fixed-execution.md#fixed-candidate-comparison)
and [tlv-rs reports](tlv-rs.md)
contain expectations from the pinned MIT-licensed OpenTLV Corpus. Their
REUSE entries retain its copyright notice. Code,
TLV-encoded samples, captures, and benchmark inputs taken from a
specification, a standard, a device, or another project are third-party
material. Before adding any:

1. Confirm that its license permits redistribution and is compatible with
   the MIT License. Do not add material whose redistribution rights are
   unknown.
2. Keep its upstream copyright and license notices.
3. Add its license text to `LICENSES/` under the SPDX identifier, and give
   the files their own REUSE annotation or sidecars with that identifier.
4. Record its source, revision, and modifications in the pull request and,
   where its license requires, next to the files.

Do not add samples or captures that contain personal data, credentials, or
other sensitive values, even when their license permits redistribution.

A library or implementation that TestLab exercises is a dependency, not part
of this repository. Review its license before it is added as a dependency,
and do not copy its sources into the repository without following the steps
above.

The Jhuster/TLV [C experiment](external-fixed-libraries.md#reproduce-the-jhustertlv-c-observations),
[C adapter](jhuster-tlv.md#what-the-c-adapter-observes)
and [Java adapter](jhuster-tlv.md#what-the-java-adapter-observes)
build locally from the pinned archive. The C sources and
[Java source](https://github.com/Jhuster/TLV/blob/daf64b6629526ed6b571bfdd226381df6671294e/Java/TlvBox.java)
carry Jhuster's copyright notice and the LGPL-2.1-or-later grant. TestLab
distributes its MIT-licensed observers and their output. Running the
library is permitted under section 0. If distributing upstream source, retain
its notices and license. If distributing the library binary, provide access
to the corresponding source under section 4. Distributing the linked observer
also requires the notices, license and user modification and debugging rights
in section 6. For this build, section 6(a) provides a route by supplying the
library source and the observer source or object files needed to relink it.
See the [pinned license](https://github.com/Jhuster/TLV/blob/daf64b6629526ed6b571bfdd226381df6671294e/LICENSE)
and [source notice](https://github.com/Jhuster/TLV/blob/daf64b6629526ed6b571bfdd226381df6671294e/c/tlv_box.h).

The [go-tlv observer](go-tlv.md#dependency-license) links against
Paulo Avelar's MIT-licensed module. The Go module cache contains the
upstream license for distribution with a linked binary.

The [tlv-codec adapter](tlv-codec.md#dependency-license) depends on a
crate whose manifest declares MIT OR Apache-2.0 but which ships no license
text or copyright notice. TestLab does not distribute the crate or the
adapter executable.

The [uttlv adapter](uttlv.md) uses the upstream wheel as a test dependency.
Its bundled MIT license names Fernando C. Souza, copyright 2020. A
redistribution of the wheel must retain its copyright and permission notice.
TestLab distributes the adapter and its recorded observation, not the wheel.

## Checking the metadata

The `reuse` hook runs `reuse lint` on every commit, as described in the
[development guide](development.md#run-the-local-checks). To run it alone:

```sh
pre-commit run reuse --all-files
```

The check fails when a file lacks copyright or license information, when a
license identifier is invalid or has no text in `LICENSES/`, or when a
license text in `LICENSES/` is unused. It also checks untracked files that
Git does not ignore.

[REUSE Specification 3.3]: https://reuse.software/spec-3.3/
[licensing policy]: https://github.com/OpenTLV/.github/blob/main/docs/licensing.md
