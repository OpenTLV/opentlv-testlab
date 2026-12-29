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
import tomllib

from opentlv_probe import SelectionPolicy, load_snapshot, report_error, select

from release_contract import DESCRIPTOR, PINS, RUST_LENGTH_WIDTHS


def inspect(report_path, corpus, cargo_metadata):
    report = json.loads(report_path.read_bytes())
    error = report_error(report)
    assert error is None, error
    assert report["ci"]["exit_code"] == 0 and report["corpus"]["conformance_evidence"]
    session, = report["implementations"]
    assert session["session"]["status"] == "completed"
    pin = PINS["tlv_rs"]
    lock = tomllib.loads(Path("adapters/rust/tlv-rs/Cargo.lock").read_text(encoding="utf-8"))
    crate, = (p for p in lock["package"] if p["name"] == "tlv-rs")
    assert (crate["version"], crate["checksum"]) == (pin["version"], pin["archive"]["sha256"])
    if cargo_metadata:
        packages = json.loads(cargo_metadata.read_bytes())["packages"]
        package, = (p for p in packages if p["name"] == "tlv-rs")
        vcs = Path(package["manifest_path"]).with_name(".cargo_vcs_info.json")
        assert json.loads(vcs.read_bytes())["git"]["sha1"] == pin["commit"]
    assert session["implementation"] == {"name": "tlv-rs", "version": pin["version"], "revision": pin["commit"]}
    assert session["adapter"]["name"] == "tlv-rs-adapter"

    reader = json.loads(Path("docs/evidence/fixed-candidate/reader-report.json").read_bytes())
    with Path("docs/evidence/pre-migration/checks.tsv").open(encoding="utf-8", newline="") as table:
        migrated = {(row["check_id"], row["baseline_digest"]): row["migrated_digest"]
                    for row in csv.DictReader(table, delimiter="\t")}
    native = {(c["check_id"], migrated[c["check_id"], c["digest"]]): c for c in reader["implementations"][0]["checks"]}
    assert len(native) == 282
    snapshot = load_snapshot(corpus)
    counts = Counter()
    for selected, check in zip(select(snapshot, SelectionPolicy.of(requests=[DESCRIPTOR])).checks, session["checks"], strict=True):
        identity = (selected.check_id, selected.digest)
        assert identity == (check["check_id"], check["digest"]), identity
        reference = native.pop(identity, None)
        config = snapshot.cases[selected.case_id].document["normative"]["configuration"]
        if config["length"]["width"] not in RUST_LENGTH_WIDTHS:
            assert check["support"] == {
                "applicability": "unsupported", "detail": "the format configuration is not supported",
            }, identity
            assert check["verdict"] == check["execution"]["status"] == "unsupported", identity
            assert check["request_id"] is None and check["response"] is None, identity
            counts["unsupported"] += 1
            continue
        assert check["support"]["applicability"] == "applicable", identity
        assert check["verdict"] == "pass", identity
        assert reference is None or reference["verdict"] == "pass", identity
        assert check["response"]["status"] == check["execution"]["status"] == "completed", identity
        assert check["request_id"] == check["response"]["id"], identity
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
    assert session["counts"] == {
        "selected": 410, "attempted": 226, "judged": 226, "pass": 226, "fail": 0,
        "unsupported": 184, "not_applicable": 0, "error": 0,
        "undeclared_limit": 0, "support_conflict": 0, "known": 0, "unresolved": 0,
    }, session["counts"]
    print(f"{report_path}: 173 matching sequences, 53 ancestor reasons, 184 configurations excluded.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("--corpus", type=Path, default=Path("build/deps/opentlv-corpus"))
    parser.add_argument("--cargo-metadata", type=Path, help="verify the source revision of the crate Cargo built")
    args = parser.parse_args()
    inspect(args.report, args.corpus, args.cargo_metadata)
