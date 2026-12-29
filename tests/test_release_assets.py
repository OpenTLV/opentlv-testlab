# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

"""Tests of the release asset tool with a synthetic repository and synthetic evidence.

Each test builds a small Git repository in a temporary directory, with a
synthetic fixed-e2e artifact for its commit, and checks that the assets
build reproducibly, verify, and fail closed on every changed input. No
network, GitHub API, or real Probe run is used.
"""

import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import release_assets  # noqa: E402


VERSION = "0.1.0-rc.1"
PINS = {
    "opentlv": {"version": "0.2.0", "commit": "1" * 40},
    "probe": {"commit": "2" * 40, "report_schema_version": 5},
    "corpus": {"commit": "3" * 40, "snapshot_sha256": "4" * 64, "standard": "urn:example:fixed"},
}
DECLARATIONS = b'{\n  "declarations": []\n}\n'
REQUESTS = [["urn:example:fixed", "flat", *request.split(" ")] for request in (
    "decode strict sequence", "lookup strict any", "lookup strict first", "lookup strict last")]
SELECTION = [("a", "d1"), ("b", "d2"), ("c", "d3")]
GIT_ENV = {
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_AUTHOR_NAME": "Example",
    "GIT_AUTHOR_EMAIL": "example@example.invalid",
    "GIT_COMMITTER_NAME": "Example",
    "GIT_COMMITTER_EMAIL": "example@example.invalid",
    "GIT_AUTHOR_DATE": "2026-12-21T12:00:00Z",
    "GIT_COMMITTER_DATE": "2026-12-21T12:00:00Z",
}


def run_git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True,
                          env={**os.environ, **GIT_ENV}).stdout.strip()


def report(sha, selected=3, checks=SELECTION, library="1" * 40, **changes):
    value = {
        "schema": "urn:opentlv:probe:schema:report:5",
        "reproduction": {"command": ["opentlv-probe", "run", "--report", "build/fixed-report.json", "--",
                                     "build/adapter/opentlv-adapter"]},
        "corpus": {"snapshot": {"commit": "3" * 40, "sha256": "4" * 64}},
        "selection": {"cases": [], "requests": REQUESTS},
        "known_defects": {"sha256": hashlib.sha256(DECLARATIONS).hexdigest()},
        "ci": {"result": "success", "exit_code": 0, "reasons": []},
        "implementations": [{
            "adapter": {"name": "opentlv-adapter", "version": "0.1.0-dev", "revision": sha},
            "implementation": {"name": "OpenTLV", "version": "0.2.0", "revision": library},
            "checks": [{"check_id": name, "digest": digest, "state": "active"} for name, digest in checks],
            "counts": {"selected": selected, "judged": selected, "pass": selected, "fail": 0, "known": 0,
                       "unresolved": 0, "unsupported": 0},
            "groups": [{"request": {"operation": operation, "strictness": strictness, "view": view},
                        "counts": dict.fromkeys(("selected", "judged", "pass", "fail", "known", "unsupported"), 0)
                        | ({"selected": 3, "judged": 3, "pass": 3} if operation == "decode" else {})}
                       for _, _, operation, strictness, view in REQUESTS],
        }],
    }
    value.update(changes)
    return json.dumps(value, indent=2).encode()


class ReleaseAssetsTest(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        run_git(self.repo, "init", "--quiet", "--initial-branch=main")
        (self.repo / "pins.json").write_bytes(json.dumps(PINS, indent=2).encode() + b"\n")
        (self.repo / "known-defects.json").write_bytes(DECLARATIONS)
        (self.repo / "src").mkdir()
        (self.repo / "src/main.cpp").write_bytes(b"int main() { return 0; }\n")
        (self.repo / "run.sh").write_bytes(b"#!/bin/sh\nexit 0\n")
        run_git(self.repo, "add", ".")
        run_git(self.repo, "update-index", "--chmod=+x", "run.sh")
        run_git(self.repo, "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "Candidate")
        self.sha = run_git(self.repo, "rev-parse", "HEAD")
        self.evidence = self.write_evidence(self.root / "evidence")

    def write_evidence(self, directory, **overrides):
        directory.mkdir()
        files = {
            "pins.json": (self.repo / "pins.json").read_bytes(),
            "known-defects.json": (self.repo / "known-defects.json").read_bytes(),
            "provenance.txt": (f"{self.sha}\nhttps://github.com/OpenTLV/opentlv-testlab/actions/runs/1/attempts/1\n"
                               f"cmake version 3.31.6\nprobe {'2' * 40}\ncorpus {'3' * 40}\n").encode(),
            "probe-exit.txt": b"0\n",
            "fixed-report.json": report(self.sha),
            "fixed-selection.tsv": b"a\td1\tactive\nb\td2\tactive\nc\td3\tactive\n",
        }
        files.update(overrides)
        for name, data in files.items():
            if data is not None:
                (directory / name).write_bytes(data)
        return directory

    def build(self, evidence=None, output=None, version=VERSION, sha=None):
        output = output or self.root / "assets"
        return release_assets.build(self.repo, sha or self.sha, version, evidence or self.evidence, output), output

    def assert_fails(self, message, call, *args):
        with self.assertRaises(release_assets.AssetError) as raised:
            call(*args)
        self.assertIn(message, str(raised.exception))

    def test_build_and_verify(self):
        (digests, summary), output = self.build()
        names = release_assets.asset_names(VERSION)
        self.assertEqual(sorted(path.name for path in output.iterdir()), names)
        self.assertEqual(sorted(digests), names)
        self.assertEqual(sorted(summary["requests"]), [" ".join(request[2:]) for request in REQUESTS])
        self.assertEqual(summary["requests"]["decode strict sequence"]["pass"], 3)
        self.assertEqual(summary["adapter_version"], "0.1.0-dev")
        checksums = (output / "SHA256SUMS").read_text(encoding="ascii")
        self.assertEqual(checksums, "".join(
            f"{hashlib.sha256((output / name).read_bytes()).hexdigest()}  {name}\n"
            for name in sorted([release_assets.source_name(VERSION), release_assets.evidence_name(VERSION)])))
        self.assertEqual(release_assets.verify(self.repo, self.sha, VERSION, output), (digests, summary))

    def test_source_archive_layout(self):
        _, output = self.build()
        with release_assets.read_tar(output / release_assets.source_name(VERSION)) as tar:
            self.assertEqual(tar.pax_headers["comment"], self.sha)
            members = {member.name: member for member in tar}
        root = f"opentlv-testlab-{VERSION}"
        self.assertEqual(members[f"{root}/run.sh"].mode, 0o755)
        self.assertEqual(members[f"{root}/src/main.cpp"].mode, 0o644)
        with (output / release_assets.source_name(VERSION)).open("rb") as raw:
            header = raw.read(10)
        # gzip header: no file name flag and modification time zero.
        self.assertEqual((header[3], header[4:8]), (0, b"\0\0\0\0"))

    def test_evidence_archive_layout(self):
        _, output = self.build()
        root = f"opentlv-testlab-{VERSION}-fixed-e2e"
        with release_assets.read_tar(output / release_assets.evidence_name(VERSION)) as tar:
            members = tar.getmembers()
            self.assertEqual([m.name for m in members], [root] + [f"{root}/{n}" for n in release_assets.EVIDENCE])
            self.assertTrue(all(m.uid == 0 and m.gid == 0 and not m.uname and not m.gname for m in members))
            self.assertEqual(tar.extractfile(f"{root}/fixed-report.json").read(),
                             (self.evidence / "fixed-report.json").read_bytes())

    def test_build_is_reproducible_across_paths(self):
        _, first = self.build(output=self.root / "one")
        clone = self.root / "clone"
        subprocess.run(["git", "clone", "--quiet", "--no-local", str(self.repo), str(clone)], check=True,
                       capture_output=True, env={**os.environ, **GIT_ENV})
        second = self.root / "two"
        release_assets.build(clone, self.sha, VERSION, self.evidence, second)
        for name in release_assets.asset_names(VERSION):
            self.assertEqual((first / name).read_bytes(), (second / name).read_bytes(), name)

    def test_prerelease_and_build_identifiers_name_the_assets(self):
        version = "1.2.3-rc.1+build.7"
        _, output = self.build(version=version)
        self.assertIn(f"opentlv-testlab-{version}-source.tar.gz", [p.name for p in output.iterdir()])

    def test_rejects_invalid_versions_and_commits(self):
        for version in ("v0.1.0", "0.1", "01.0.0", "0.1.0-01", "0.1.0-", "0.1.0+", ""):
            with self.subTest(version=version):
                self.assert_fails("SemVer", self.build, None, self.root / f"out-{len(version)}", version)
        self.assert_fails("full lowercase commit SHA", self.build, None, None, VERSION, self.sha[:12])
        self.assert_fails("full lowercase commit SHA", self.build, None, None, VERSION, self.sha.upper())
        self.assert_fails("not a commit", self.build, None, None, VERSION, "f" * 40)

    def test_rejects_non_empty_output(self):
        output = self.root / "assets"
        output.mkdir()
        (output / "stale").write_bytes(b"")
        self.assert_fails("must be empty", self.build)

    def test_rejects_evidence_of_another_run(self):
        other = "e" * 40
        cases = {
            "missing file": {"fixed-selection.tsv": None},
            "different pins": {"pins.json": b"{}\n"},
            "different declarations": {"known-defects.json": b'{"declarations": [1]}\n'},
            "other commit": {"provenance.txt": f"{other}\nprobe {'2' * 40}\ncorpus {'3' * 40}\n".encode()},
            "other dependency checkout": {"provenance.txt": f"{self.sha}\nprobe {other}\ncorpus {'3' * 40}\n".encode()},
            "failed run": {"probe-exit.txt": b"3\n"},
            "failed report": {"fixed-report.json": report(self.sha, ci={"result": "mismatch", "exit_code": 3,
                                                                       "reasons": ["unresolved-mismatch"]})},
            "other adapter": {"fixed-report.json": report(other)},
            "other selection": {"fixed-report.json": report(self.sha, selected=2)},
            "candidate report": {"fixed-report.json": report(self.sha, library="5" * 40)},
            "lost check with the same count": {
                "fixed-report.json": report(self.sha, checks=[("a", "d1"), ("b", "d2"), ("d", "d3")])},
            "other definition": {"fixed-report.json": report(self.sha, checks=[("a", "d1"), ("b", "d2"), ("c", "d4")])},
            "other snapshot": {"fixed-report.json": report(
                self.sha, corpus={"snapshot": {"commit": "3" * 40, "sha256": "5" * 64}})},
            "other report version": {"fixed-report.json": report(self.sha, schema="urn:opentlv:probe:schema:report:2")},
            "other recorded declarations": {"fixed-report.json": report(self.sha, known_defects={"sha256": "0" * 64})},
            "smoke scope": {"fixed-report.json": report(self.sha, selection={
                "cases": ["a"], "requests": REQUESTS})},
            "missing request": {"fixed-report.json": report(self.sha, selection={
                "cases": [], "requests": REQUESTS[:1]})},
            "other adapter command": {"fixed-report.json": report(self.sha, reproduction={"command": [
                "opentlv-probe", "run", "--report", "build/fixed-candidate/reader-report.json", "--",
                "build/fixed-candidate/opentlv-adapter"]})},
            "empty selection": {"fixed-selection.tsv": b""},
        }
        for index, (case, overrides) in enumerate(cases.items()):
            with self.subTest(case=case):
                evidence = self.write_evidence(self.root / f"evidence-{index}", **overrides)
                with self.assertRaises(release_assets.AssetError):
                    self.build(evidence=evidence, output=self.root / f"assets-{index}")

    def test_rejects_extra_evidence_file(self):
        (self.evidence / "token.txt").write_bytes(b"secret")
        self.assert_fails("expected only", self.build)

    def test_verify_fails_closed(self):
        _, output = self.build()
        source = output / release_assets.source_name(VERSION)
        evidence = output / release_assets.evidence_name(VERSION)
        checksums = output / "SHA256SUMS"
        original = {path: path.read_bytes() for path in (source, evidence, checksums)}

        def restore():
            for path, data in original.items():
                path.write_bytes(data)
            for path in output.iterdir():
                if path not in original:
                    path.unlink()

        def verify():
            release_assets.verify(self.repo, self.sha, VERSION, output)

        source.write_bytes(original[source] + b"\0")
        self.assert_fails("differs from SHA256SUMS", verify)
        restore()
        checksums.write_bytes(original[checksums].replace(b"\n", b"\r\n"))
        self.assert_fails("SHA256SUMS must", verify)
        restore()
        checksums.write_bytes(b"".join(reversed(original[checksums].splitlines(keepends=True))))
        self.assert_fails("SHA256SUMS must list", verify)
        restore()
        (output / "extra.txt").write_bytes(b"")
        self.assert_fails("expected only", verify)
        restore()
        self.assert_fails("SemVer", release_assets.verify, self.repo, self.sha, "v" + VERSION, output)
        restore()
        verify()

    def rewrite_source(self, output, change):
        """Rewrite the source archive with a changed tar stream and a matching SHA256SUMS."""
        source = output / release_assets.source_name(VERSION)
        with release_assets.read_tar(source) as tar:
            members = [(m, tar.extractfile(m).read() if m.isfile() else None) for m in tar.getmembers()]
            pax = dict(tar.pax_headers)
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w", format=tarfile.PAX_FORMAT, pax_headers=pax) as tar:
            for member, data in change(members):
                tar.addfile(member, io.BytesIO(data) if data is not None else None)
        release_assets.write_gzip(source, stream.getvalue())
        evidence = output / release_assets.evidence_name(VERSION)
        release_assets.write_checksums(output, [source, evidence])

    def test_verify_compares_the_source_with_the_tree(self):
        root = f"opentlv-testlab-{VERSION}"

        def changed_content(members):
            for member, data in members:
                if member.name == f"{root}/src/main.cpp":
                    data = b"int main() { return 1; }\n"
                    member.size = len(data)
                yield member, data

        def dropped_file(members):
            return [(m, d) for m, d in members if m.name != f"{root}/run.sh"]

        def lost_mode(members):
            for member, data in members:
                if member.name == f"{root}/run.sh":
                    member.mode = 0o644
                yield member, data

        def added_file(members):
            extra = tarfile.TarInfo(f"{root}/extra.txt")
            extra.size = 1
            return list(members) + [(extra, b"x")]

        def outside_root(members):
            extra = tarfile.TarInfo("elsewhere/file.txt")
            extra.size = 1
            return list(members) + [(extra, b"x")]

        cases = {"content differs": changed_content, "missing": dropped_file, "content or mode differs": lost_mode,
                 "unexpected": added_file, "outside": outside_root}
        for index, (message, change) in enumerate(cases.items()):
            with self.subTest(message=message):
                _, output = self.build(output=self.root / f"assets-{index}")
                self.rewrite_source(output, change)
                self.assert_fails(message.split(" ")[0], release_assets.verify, self.repo, self.sha, VERSION, output)

    def test_verify_rejects_another_commit(self):
        _, output = self.build()
        (self.repo / "src/main.cpp").write_bytes(b"int main() { return 2; }\n")
        run_git(self.repo, "-c", "commit.gpgsign=false", "commit", "--quiet", "-am", "Next")
        other = run_git(self.repo, "rev-parse", "HEAD")
        self.assert_fails("built from commit", release_assets.verify, self.repo, other, VERSION, output)

    def test_attach_uploads_missing_assets_and_checks_digests(self):
        (digests, _), output = self.build()
        uploaded = {}
        calls = []

        def fake_gh(*args):
            calls.append(args)
            if args[0] == "api":
                assets = [{"name": n, "state": "uploaded", "digest": "sha256:" + d} for n, d in uploaded.items()]
                return json.dumps({"tag_name": "v" + VERSION, "draft": False, "assets": assets})
            self.assertEqual(args[:3], ("release", "upload", "v" + VERSION))
            for path in args[3:-2]:
                uploaded[Path(path).name] = digests[Path(path).name]
            return ""

        with mock.patch.object(release_assets, "gh", fake_gh):
            release_assets.attach(output, VERSION, "OpenTLV/example", digests)
            self.assertEqual(uploaded, digests)
            self.assertEqual(sum(call[0] == "release" for call in calls), 1)
            # A retry with every asset present uploads nothing.
            calls.clear()
            release_assets.attach(output, VERSION, "OpenTLV/example", digests)
            self.assertEqual([call[0] for call in calls], ["api"])

    def test_attach_stops_on_conflicting_assets(self):
        (digests, _), output = self.build()
        name = release_assets.source_name(VERSION)
        cases = {
            "does not match": [{"name": name, "state": "uploaded", "digest": "sha256:" + "0" * 64}],
            "incomplete": [{"name": name, "state": "starter", "digest": "sha256:" + digests[name]}],
            "unexpected": [{"name": "other.zip", "state": "uploaded", "digest": "sha256:" + "0" * 64}],
        }
        for case, assets in cases.items():
            with self.subTest(case=case):
                release = json.dumps({"tag_name": "v" + VERSION, "draft": False, "assets": assets})
                with mock.patch.object(release_assets, "gh", side_effect=[release]) as fake:
                    self.assertRaises(release_assets.AssetError, release_assets.attach, output, VERSION,
                                      "OpenTLV/example", digests)
                    self.assertEqual(fake.call_count, 1)

    def test_attach_requires_a_published_release(self):
        (digests, _), output = self.build()
        release = json.dumps({"tag_name": "v" + VERSION, "draft": True, "assets": []})
        with mock.patch.object(release_assets, "gh", side_effect=[release]):
            self.assert_fails("no published Release", release_assets.attach, output, VERSION, "OpenTLV/example",
                              digests)

    def test_attach_fails_when_an_upload_does_not_appear(self):
        (digests, _), output = self.build()
        empty = json.dumps({"tag_name": "v" + VERSION, "draft": False, "assets": []})
        with mock.patch.object(release_assets, "gh", side_effect=[empty, "", empty]):
            self.assert_fails("still missing", release_assets.attach, output, VERSION, "OpenTLV/example", digests)

    def test_command_line(self):
        output = self.root / "cli"
        script = Path(release_assets.__file__)
        common = ["--dir", str(output), "--sha", self.sha, "--version", VERSION, "--repo-dir", str(self.repo)]
        built = subprocess.run([sys.executable, "-B", str(script), "build", *common, "--evidence", str(self.evidence)],
                               capture_output=True, text=True)
        self.assertEqual(built.returncode, 0, built.stderr)
        self.assertEqual(len(built.stdout.splitlines()), 3)
        checked = subprocess.run([sys.executable, "-B", str(script), "verify", *common],
                                 capture_output=True, text=True)
        self.assertEqual((checked.returncode, checked.stdout), (0, built.stdout))
        (output / "SHA256SUMS").write_bytes(b"")
        failed = subprocess.run([sys.executable, "-B", str(script), "verify", *common],
                                capture_output=True, text=True)
        self.assertEqual(failed.returncode, 1)
        self.assertIn("SHA256SUMS", failed.stderr)
        usage = subprocess.run([sys.executable, "-B", str(script), "attach", *common], capture_output=True, text=True)
        self.assertEqual(usage.returncode, 2)


if __name__ == "__main__":
    unittest.main()
