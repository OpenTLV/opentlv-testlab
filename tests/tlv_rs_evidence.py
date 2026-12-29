# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

"""Check tlv-rs coverage and compare its observations with the reviewed baseline.

The baseline reader report covers the 282 checks of the old Corpus pin. Its
digests map to the new ones through the reviewed table of the baseline. The
128 checks added since then have no reader report there, so their observations
are compared with the expectations of the pinned Corpus.
"""

import argparse
from collections import Counter
import csv
import json
from pathlib import Path
import sys
import tomllib

from fixed_evidence import CORPUS, PLATFORMS, verify_file
from release_contract import DECODE, PINS


def inspect_crate(cargo_metadata):
    pin = PINS["tlv_rs"]
    lock = tomllib.loads(Path("adapters/rust/tlv-rs/Cargo.lock").read_text(encoding="utf-8"))
    crate, = (p for p in lock["package"] if p["name"] == "tlv-rs")
    assert (crate["version"], crate["checksum"]) == (pin["version"], pin["archive"]["sha256"])
    if cargo_metadata:
        packages = json.loads(cargo_metadata.read_bytes())["packages"]
        package, = (p for p in packages if p["name"] == "tlv-rs")
        vcs = Path(package["manifest_path"]).with_name(".cargo_vcs_info.json")
        assert json.loads(vcs.read_bytes())["git"]["sha1"] == pin["commit"]


def inspect(report_path, corpus, cargo_metadata, platform, provenance):
    inspect_crate(cargo_metadata)
    session = verify_file("tlv-rs", report_path, platform=platform, corpus=corpus, provenance=provenance)
    reader = json.loads(Path("docs/evidence/fixed-candidate/reader-report.json").read_bytes())
    with Path("docs/evidence/pre-migration/checks.tsv").open(encoding="utf-8", newline="") as table:
        migrated = {(row["check_id"], row["baseline_digest"]): row["migrated_digest"]
                    for row in csv.DictReader(table, delimiter="\t")}
    native = {(c["check_id"], migrated[c["check_id"], c["digest"]]): c for c in reader["implementations"][0]["checks"]}
    assert len(native) == 282
    counts = Counter()
    # verify_file has checked that the strict lookups are unsupported.
    for check in (check for check in session["checks"] if check["request"] == DECODE):
        check_id = check["check_id"]
        identity = (check_id, check["digest"])
        reference = native.pop(identity, None)
        if check["verdict"] == "unsupported":
            assert check["support"]["detail"] == "the format configuration is not supported", identity
            assert check["request_id"] is None, identity
            counts["unsupported"] += 1
            continue
        assert reference is None or reference["verdict"] == "pass", identity
        observed = check["response"]["observation"]
        other = reference["response"]["observation"] if reference else check["expect"]["result"]
        counts[observed["outcome"]] += 1
        if observed["outcome"] == "accept":
            assert observed == other, identity
        else:
            assert other["outcome"] == "reject", identity
            assert reference is None or reference["reason_match"] == "exact", identity
            assert observed == {"outcome": "reject", "reason": "truncated"}, identity
            assert check["reason_match"] == "ancestor", identity
            assert check["response"]["native_code"] == "scroll::Error::TooBig", identity
    assert not native, sorted(native)
    assert counts == {"accept": 173, "reject": 53, "unsupported": 184}, counts
    print(f"{report_path}: 173 matching sequences, 53 ancestor reasons, 184 configurations excluded.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("--corpus", type=Path, default=CORPUS)
    parser.add_argument("--cargo-metadata", type=Path, help="verify the source revision of the crate Cargo built")
    parser.add_argument("--platform", choices=PLATFORMS, default=sys.platform, help="the platform of the run")
    parser.add_argument("--provenance", type=Path, help="the toolchain record that was retained with the report")
    args = parser.parse_args()
    inspect(args.report, args.corpus, args.cargo_metadata, args.platform, args.provenance)
