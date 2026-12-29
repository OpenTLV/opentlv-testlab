# SPDX-FileCopyrightText: 2026 Marek Cingel
# SPDX-License-Identifier: MIT

"""Build, verify, and attach the release assets of OpenTLV TestLab.

A release carries three assets for one candidate commit and version:

- ``opentlv-testlab-<version>-source.tar.gz``: the candidate's Git tree,
  under the root ``opentlv-testlab-<version>/``, packaged reproducibly by
  ``git archive``.
- ``opentlv-testlab-<version>-fixed-e2e.tar.gz``: the Fixed TLV conformance
  evidence that the ``fixed-e2e`` job of the candidate's Full CI run
  retained, under the root ``opentlv-testlab-<version>-fixed-e2e/``.
- ``SHA256SUMS``: the SHA-256 digests of both archives, in ``sha256sum``
  format.

``build`` packages the assets from a Git checkout that contains the
candidate and from the downloaded ``fixed-e2e`` artifact. ``verify`` checks
a directory of assets against the candidate. ``attach`` verifies them and
uploads them to the candidate's GitHub Release with the GitHub CLI. The
tool uses the Python standard library only. See docs/releasing.md.
"""

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile


NAME = "opentlv-testlab"
CHECKSUMS = "SHA256SUMS"
# The files that the fixed-e2e job retains, in archive order.
EVIDENCE = (
    "pins.json",
    "known-defects.json",
    "provenance.txt",
    "probe-exit.txt",
    "fixed-report.json",
    "fixed-selection.tsv",
)
# The scope of the released run, in the order of a report. Smoke reports have another one.
RUN_REQUESTS = (("flat", "decode", "strict", "sequence"), ("flat", "lookup", "strict", "any"),
                ("flat", "lookup", "strict", "first"), ("flat", "lookup", "strict", "last"))
RUN_REPORT = "build/fixed-report.json"
RUN_ADAPTER = "build/adapter/opentlv-adapter"
# Files of the candidate that the evidence must contain unchanged.
COMMITTED = ("pins.json", "known-defects.json")
COMMIT = re.compile(r"[0-9a-f]{40}")
CHECKSUM_LINE = re.compile(r"([0-9a-f]{64})  (\S+)")
# SemVer 2.0.0, https://semver.org/spec/v2.0.0.html
_NUMBER = r"(?:0|[1-9][0-9]*)"
_PRERELEASE = r"(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
_BUILD = r"[0-9A-Za-z-]+"
VERSION = re.compile(
    rf"{_NUMBER}\.{_NUMBER}\.{_NUMBER}"
    rf"(?:-{_PRERELEASE}(?:\.{_PRERELEASE})*)?"
    rf"(?:\+{_BUILD}(?:\.{_BUILD})*)?"
)
FILE_MODES = {"100644": 0o644, "100755": 0o755}


class AssetError(Exception):
    """A release asset or its input does not meet the contract."""


def require(condition, message):
    if not condition:
        raise AssetError(message)


def check_identity(sha, version):
    require(COMMIT.fullmatch(sha or ""), f"expected a full lowercase commit SHA, got {sha!r}")
    require(VERSION.fullmatch(version or ""), f"expected a SemVer 2.0.0 version without v, got {version!r}")


def source_name(version):
    return f"{NAME}-{version}-source.tar.gz"


def evidence_name(version):
    return f"{NAME}-{version}-fixed-e2e.tar.gz"


def asset_names(version):
    return sorted([source_name(version), evidence_name(version), CHECKSUMS])


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def git(repo, *args, **kwargs):
    """Run Git in the repository without replacement objects or user attributes."""
    command = ["git", "--no-replace-objects", "-C", str(repo), *args]
    env = {**os.environ, "GIT_ATTR_NOSYSTEM": "1", "GIT_CONFIG_NOSYSTEM": "1"}
    return subprocess.run(command, check=True, capture_output=True, env=env, **kwargs).stdout


def resolve_commit(repo, sha):
    try:
        resolved = git(repo, "rev-parse", "--verify", "--end-of-options", f"{sha}^{{commit}}", text=True).strip()
    except subprocess.CalledProcessError as error:
        raise AssetError(f"{repo}: the candidate {sha} is not a commit of this repository") from error
    require(resolved == sha, f"{repo}: {sha} resolves to {resolved}")
    return resolved


def commit_time(repo, sha):
    return int(git(repo, "show", "-s", "--format=%ct", sha, text=True).strip())


def committed_file(repo, sha, path):
    return git(repo, "cat-file", "blob", f"{sha}:{path}")


def write_gzip(path, data):
    """Write data with gzip at a fixed time and without a file name, so equal input gives equal bytes."""
    with path.open("wb") as raw, gzip.GzipFile(filename="", fileobj=raw, mode="wb", compresslevel=9,
                                               mtime=0) as compressed:
        compressed.write(data)


def build_source(repo, sha, version, output):
    """Package the candidate tree with git archive under the versioned root."""
    # Git supplies the tree order, the file modes, the commit time, and the
    # commit ID in the global PAX header. The options remove the local
    # settings that could change the bytes.
    tar = git(repo, "-c", "core.autocrlf=false", "-c", "core.eol=lf",
              "-c", f"core.attributesFile={os.devnull}", "-c", "tar.umask=0022",
              "archive", "--format=tar", f"--prefix={NAME}-{version}/", sha)
    archive = output / source_name(version)
    write_gzip(archive, tar)
    return archive


def check_evidence_files(repo, sha, version, files):
    """Check the retained fixed-e2e evidence against the candidate.

    ``files`` maps each evidence file name to its bytes. Probe supplies every
    verdict; this check only confirms that the evidence belongs to the
    candidate and that the run succeeded.
    """
    require(sorted(files) == sorted(EVIDENCE),
            f"expected the evidence files {sorted(EVIDENCE)}, found {sorted(files)}")
    for path in COMMITTED:
        require(files[path] == committed_file(repo, sha, path),
                f"evidence {path} differs from the candidate's {path}")
    pins = json.loads(files["pins.json"])

    provenance = files["provenance.txt"].decode("utf-8").splitlines()
    require(provenance and provenance[0] == sha,
            f"evidence provenance.txt names commit {provenance[:1]}, expected {sha}")
    for dep in ("probe", "corpus"):
        line = f"{dep} {pins[dep]['commit']}"
        require(line in provenance, f"evidence provenance.txt lacks the pinned checkout '{line}'")

    require(files["probe-exit.txt"].decode("ascii").strip() == "0",
            "evidence probe-exit.txt does not record exit status 0")
    selection = files["fixed-selection.tsv"].decode("utf-8").splitlines()
    require(selection, "evidence fixed-selection.tsv is empty")

    report = json.loads(files["fixed-report.json"])
    require(report.get("ci", {}).get("exit_code") == 0 and report["ci"].get("result") == "success",
            "evidence fixed-report.json does not record a successful Probe run")
    contract = f"urn:opentlv:probe:schema:report:{pins['probe']['report_schema_version']}"
    require(report.get("schema") == contract,
            f"evidence fixed-report.json has schema {report.get('schema')}, expected {contract}")
    snapshot = report.get("corpus", {}).get("snapshot") or {}
    require(snapshot.get("commit") == pins["corpus"]["commit"]
            and snapshot.get("sha256") == pins["corpus"]["snapshot_sha256"],
            f"evidence fixed-report.json records Corpus snapshot {snapshot}, not the pinned one")
    require((report.get("known_defects") or {}).get("sha256")
            == hashlib.sha256(files["known-defects.json"]).hexdigest(),
            "evidence fixed-report.json records another known-defects.json")
    descriptors = [[pins["corpus"]["standard"], *request] for request in RUN_REQUESTS]
    scope = report.get("selection") or {}
    require(scope.get("requests") == descriptors and scope.get("cases") == [],
            f"evidence fixed-report.json records another scope: {scope}")
    command = (report.get("reproduction") or {}).get("command") or []
    require(RUN_REPORT in command and command[-2:] == ["--", RUN_ADAPTER],
            f"evidence fixed-report.json records another command: {command}")
    sessions = report.get("implementations") or []
    require(len(sessions) == 1, "evidence fixed-report.json does not record exactly one implementation")
    session = sessions[0]
    adapter = session.get("adapter") or {}
    require(adapter.get("name") == "opentlv-adapter" and adapter.get("revision") == sha,
            f"evidence fixed-report.json records adapter {adapter}, not the candidate {sha}")
    library = {"name": "OpenTLV", "version": pins["opentlv"]["version"], "revision": pins["opentlv"]["commit"]}
    require(session.get("implementation") == library,
            f"evidence fixed-report.json records implementation {session.get('implementation')}, expected {library}")
    checks = ["\t".join((check["check_id"], check["digest"], check["state"])) for check in session.get("checks") or []]
    require(checks == selection, "evidence fixed-report.json checks differ from the recorded selection")
    counts = session.get("counts") or {}
    require(counts.get("selected") == len(selection) and counts.get("judged", 0) > 0,
            "evidence fixed-report.json counts do not match the recorded selection")
    groups = {" ".join(group["request"][name] for name in ("operation", "strictness", "view")):
              {name: group["counts"][name] for name in ("selected", "judged", "pass", "fail", "known", "unsupported")}
              for group in session.get("groups") or []}
    require(sorted(groups) == [" ".join(request[1:]) for request in RUN_REQUESTS],
            f"evidence fixed-report.json has results for other requests: {sorted(groups)}")
    # The results of different requests are never added up.
    return {"requests": groups, "adapter_version": adapter.get("version")}


def build_evidence(repo, sha, version, evidence_dir, output):
    """Package the retained fixed-e2e evidence reproducibly under the versioned root."""
    found = sorted(path.name for path in evidence_dir.iterdir())
    require(found == sorted(EVIDENCE), f"{evidence_dir}: expected only {sorted(EVIDENCE)}, found {found}")
    files = {}
    for name in EVIDENCE:
        path = evidence_dir / name
        require(path.is_file() and not path.is_symlink(), f"{path}: expected a regular file")
        files[name] = path.read_bytes()
    check_evidence_files(repo, sha, version, files)

    root = f"{NAME}-{version}-fixed-e2e"
    mtime = commit_time(repo, sha)
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        directory = tarfile.TarInfo(root)
        directory.type = tarfile.DIRTYPE
        directory.mode = 0o755
        directory.mtime = mtime
        tar.addfile(directory)
        for name in EVIDENCE:
            member = tarfile.TarInfo(f"{root}/{name}")
            member.size = len(files[name])
            member.mode = 0o644
            member.mtime = mtime
            tar.addfile(member, io.BytesIO(files[name]))
    archive = output / evidence_name(version)
    write_gzip(archive, stream.getvalue())
    return archive


def write_checksums(output, archives):
    lines = "".join(f"{sha256(path)}  {path.name}\n" for path in sorted(archives, key=lambda p: p.name))
    path = output / CHECKSUMS
    path.write_bytes(lines.encode("ascii"))
    return path


def build(repo, sha, version, evidence_dir, output):
    """Build the assets twice in separate directories and require identical bytes."""
    check_identity(sha, version)
    resolve_commit(repo, sha)
    output.mkdir(parents=True, exist_ok=True)
    require(not any(output.iterdir()), f"{output}: the output directory must be empty")
    with tempfile.TemporaryDirectory() as scratch:
        builds = []
        for attempt in ("first", "second"):
            directory = Path(scratch) / attempt
            directory.mkdir()
            archives = [build_source(repo, sha, version, directory),
                        build_evidence(repo, sha, version, evidence_dir, directory)]
            write_checksums(directory, archives)
            builds.append(directory)
        for name in asset_names(version):
            data = (builds[0] / name).read_bytes()
            require(data == (builds[1] / name).read_bytes(), f"{name}: two builds from the same input differ")
            (output / name).write_bytes(data)
    return verify(repo, sha, version, output)


def tree_entries(repo, sha):
    """Return the candidate's files as {path: (mode, blob ID)}."""
    entries = {}
    for record in git(repo, "ls-tree", "-r", "-z", "--full-tree", sha).split(b"\0"):
        if not record:
            continue
        meta, path = record.split(b"\t", 1)
        mode, kind, blob = meta.decode("ascii").split()
        require(kind == "blob", f"{sha}: unsupported tree entry {kind} {path!r}")
        entries[path.decode("utf-8")] = (mode, blob)
    return entries


def blob_id(data):
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def read_tar(path):
    with path.open("rb") as raw:
        return tarfile.open(fileobj=io.BytesIO(gzip.decompress(raw.read())), mode="r:")


def verify_source(repo, sha, version, path):
    """Check that the source archive holds exactly the candidate tree under its root."""
    root = f"{NAME}-{version}"
    expected = tree_entries(repo, sha)
    found = {}
    with read_tar(path) as tar:
        require(tar.pax_headers.get("comment") == sha,
                f"{path.name}: built from commit {tar.pax_headers.get('comment')}, expected {sha}")
        for member in tar:
            if member.isdir():
                require(member.name.rstrip("/") == root or member.name.startswith(root + "/"),
                        f"{path.name}: directory {member.name} is outside {root}/")
                continue
            require(member.name.startswith(root + "/"), f"{path.name}: member {member.name} is outside {root}/")
            name = member.name[len(root) + 1:]
            if member.issym():
                found[name] = ("120000", blob_id(member.linkname.encode("utf-8")))
            else:
                require(member.isfile(), f"{path.name}: member {member.name} is not a regular file")
                mode = "100755" if member.mode & 0o111 else "100644"
                found[name] = (mode, blob_id(tar.extractfile(member).read()))
    missing = sorted(expected.keys() - found.keys())
    extra = sorted(found.keys() - expected.keys())
    require(not missing and not extra, f"{path.name}: missing {missing}, unexpected {extra}")
    changed = sorted(name for name in expected if expected[name] != found[name])
    require(not changed, f"{path.name}: content or mode differs from the candidate for {changed}")


def verify_evidence(repo, sha, version, path):
    """Check the evidence archive layout and its contents against the candidate."""
    root = f"{NAME}-{version}-fixed-e2e"
    files = {}
    with read_tar(path) as tar:
        members = tar.getmembers()
        names = [member.name for member in members]
        require(names == [root] + [f"{root}/{name}" for name in EVIDENCE],
                f"{path.name}: unexpected members {names}")
        require(members[0].isdir(), f"{path.name}: {root} is not a directory")
        for member in members[1:]:
            require(member.isfile(), f"{path.name}: member {member.name} is not a regular file")
            files[member.name[len(root) + 1:]] = tar.extractfile(member).read()
    return check_evidence_files(repo, sha, version, files)


def verify(repo, sha, version, directory):
    """Check a directory that contains only the assets, and return their digests and the evidence summary."""
    check_identity(sha, version)
    resolve_commit(repo, sha)
    found = sorted(path.name for path in directory.iterdir())
    require(found == asset_names(version), f"{directory}: expected only {asset_names(version)}, found {found}")

    archives = sorted([source_name(version), evidence_name(version)])
    content = (directory / CHECKSUMS).read_bytes()
    lines = content.decode("ascii").split("\n")
    require(lines[-1] == "", f"{CHECKSUMS} must end with a newline")
    entries = [CHECKSUM_LINE.fullmatch(line) for line in lines[:-1]]
    require(all(entries) and [entry[2] for entry in entries] == archives,
            f"{CHECKSUMS} must list exactly {archives}, one line each, in this order")
    digests = {}
    for entry in entries:
        actual = sha256(directory / entry[2])
        require(actual == entry[1], f"{entry[2]}: SHA-256 {actual} differs from {CHECKSUMS} ({entry[1]})")
        digests[entry[2]] = actual
    digests[CHECKSUMS] = sha256(directory / CHECKSUMS)

    verify_source(repo, sha, version, directory / source_name(version))
    summary = verify_evidence(repo, sha, version, directory / evidence_name(version))
    return digests, summary


def gh(*args):
    result = subprocess.run(["gh", *args], capture_output=True, text=True)
    if result.returncode:
        raise AssetError(f"gh {' '.join(args[:3])} failed: {result.stderr.strip()}")
    return result.stdout


def release_assets(repo, tag):
    release = json.loads(gh("api", f"repos/{repo}/releases/tags/{tag}"))
    require(release.get("tag_name") == tag and not release.get("draft"),
            f"{repo}: no published Release for {tag}")
    return {asset["name"]: asset for asset in release.get("assets", [])}


def attach(directory, version, repo, digests):
    """Upload the missing assets, then require every Release asset to match the verified digests."""
    tag = "v" + version
    for final_check in (False, True):
        assets = release_assets(repo, tag)
        unexpected = sorted(assets.keys() - digests.keys())
        require(not unexpected, f"{tag} has unexpected Release assets: {unexpected}")
        missing = []
        for name, digest in sorted(digests.items()):
            asset = assets.get(name)
            if asset is None:
                missing.append(name)
            else:
                require(asset.get("state") == "uploaded" and asset.get("digest") == "sha256:" + digest,
                        f"{tag} asset {name} does not match the verified sha256:{digest}")
        if not missing:
            return
        require(not final_check, f"{tag} is still missing Release assets: {missing}")
        gh("release", "upload", tag, *(str(directory / name) for name in missing), "--repo", repo)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("command", choices=("build", "verify", "attach"),
                        help="build the assets, verify them, or verify and attach them to the Release")
    parser.add_argument("--dir", required=True, type=Path,
                        help="asset directory: empty for build, holding only the three assets otherwise")
    parser.add_argument("--sha", required=True, help="full candidate commit SHA")
    parser.add_argument("--version", required=True, help="full release version, without v")
    parser.add_argument("--repo-dir", type=Path, default=Path("."),
                        help="Git checkout that contains the candidate (default: the current directory)")
    parser.add_argument("--evidence", type=Path, help="downloaded fixed-e2e artifact directory, for build")
    parser.add_argument("--repo", help="OWNER/REPOSITORY of the Release, for attach")
    args = parser.parse_args(argv)
    if args.command == "build" and not args.evidence:
        parser.error("build requires --evidence")
    if args.command == "attach" and not args.repo:
        parser.error("attach requires --repo")
    try:
        if args.command == "build":
            digests, summary = build(args.repo_dir, args.sha, args.version, args.evidence, args.dir)
        else:
            digests, summary = verify(args.repo_dir, args.sha, args.version, args.dir)
            if args.command == "attach":
                attach(args.dir, args.version, args.repo, digests)
    except (AssetError, OSError, ValueError, KeyError, tarfile.TarError, subprocess.CalledProcessError) as error:
        detail = error.stderr.decode(errors="replace").strip() if isinstance(error, subprocess.CalledProcessError) \
            and isinstance(error.stderr, bytes) else ""
        parser.exit(1, f"{parser.prog}: {error}{': ' + detail if detail else ''}\n")
    for name, digest in sorted(digests.items()):
        print(f"{digest}  {name}")
    print("Fixed TLV evidence:", json.dumps(summary, sort_keys=True), file=sys.stderr)


if __name__ == "__main__":
    main()
