"""Assemble and check the release evidence attached to a GitHub Release: SHA-256 sums and the release manifest.

Every input is untrusted: files downloaded from a release, Actions artifacts and `gh` output. Errors name a fixed
reason and at most a file name or role, never file contents.
"""
import argparse
import hashlib
import json
import re
import shutil
import sys
from pathlib import Path


WORKFLOW = ".github/workflows/release.yml"
ISSUER = "https://token.actions.githubusercontent.com"
PREDICATE = "https://slsa.dev/provenance/v1"
IMAGES = {"scanner": "crab-risk-scan", "server": "crab-risk-scan-server"}
ARCHITECTURES = {"X64": "amd64", "ARM64": "arm64"}
EVIDENCE_DIR = re.compile(r"published-evidence-(X64|ARM64)-([1-9][0-9]{0,5})")
REPOSITORY = re.compile(r"([A-Za-z0-9][A-Za-z0-9-]{0,38})/([A-Za-z0-9._-]{1,100})")
TAG = re.compile(r"v([0-9]+(?:\.[0-9]+)*(?:(?:a|b|rc|\.post|\.dev)[0-9]+)*)")
COMMIT = re.compile(r"[0-9a-f]{40}")
SHA256 = re.compile(r"[0-9a-f]{64}")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
CHECKSUM_LINE = re.compile(r"([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9._+-]*)")
SUMS = "SHA256SUMS"
SMALL = 1 << 20
LARGE = 512 << 20


class EvidenceError(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise EvidenceError(reason)


def names(version):
    """Wheel, sdist and manifest file names for a version."""
    return (f"crab_risk_scan-{version}-py3-none-any.whl", f"crab_risk_scan-{version}.tar.gz",
            f"crab-risk-scan-{version}-release.json")


def identity(repository, tag, commit):
    require(isinstance(repository, str) and REPOSITORY.fullmatch(repository), "invalid repository")
    match = TAG.fullmatch(tag) if isinstance(tag, str) else None
    require(match, "invalid release tag")
    require(isinstance(commit, str) and COMMIT.fullmatch(commit), "invalid commit")
    return match.group(1)


def regular(path, limit):
    require(not path.is_symlink() and path.is_file(), f"not a regular file: {path.name}")
    require(path.stat().st_size <= limit, f"file too large: {path.name}")
    return path


def file_sha256(path, limit=LARGE):
    with regular(path, limit).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def load(path, limit=SMALL):
    try:
        return json.loads(regular(path, limit).read_bytes())
    except (ValueError, RecursionError):
        # Covers invalid UTF-8 and JSON, oversized integers and excessive nesting.
        raise EvidenceError(f"unreadable JSON: {path.name}") from None


def canonical(document):
    return json.dumps(document, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def sums_text(hashes):
    return "".join(f"{digest}  {name}\n" for name, digest in sorted(hashes.items()))


def parse_sums(text, expected):
    hashes = {}
    require(text.endswith("\n"), f"{SUMS} is malformed")
    for line in text[:-1].split("\n"):
        match = CHECKSUM_LINE.fullmatch(line)
        require(match and match.group(2) not in hashes, f"{SUMS} is malformed")
        hashes[match.group(2)] = match.group(1)
    require(set(hashes) == set(expected), f"{SUMS} does not list exactly the wheel and sdist")
    return hashes


def image_repository(repository, role):
    return f"ghcr.io/{repository.split('/')[0].lower()}/{IMAGES[role]}"


def staged_refs(refs, repository, version):
    staged = {}
    for role in IMAGES:
        name = image_repository(repository, role)
        ref = (regular(refs / f"{role}.ref", SMALL).read_text(encoding="ascii", errors="replace")).strip()
        require(re.fullmatch(re.escape(name) + r"@sha256:[0-9a-f]{64}", ref), f"unexpected staged reference: {role}")
        tags = regular(refs / f"{role}.tags", SMALL).read_text(encoding="ascii", errors="replace").split()
        require(f"{name}:{version}" in tags, f"staged tags lack the release version: {role}")
        staged[role] = ref
    return staged


def latest_evidence(root):
    """Return the newest published-evidence-<arch>-<attempt> directory for each architecture."""
    chosen = {}
    for path in root.iterdir():
        match = EVIDENCE_DIR.fullmatch(path.name)
        if not match:
            continue
        require(not path.is_symlink() and path.is_dir(), f"not a directory: {path.name}")
        arch, attempt = match.group(1), int(match.group(2))
        if arch not in chosen or attempt > chosen[arch][0]:
            chosen[arch] = (attempt, path)
    require(set(chosen) == set(ARCHITECTURES), "published evidence lacks linux/amd64 or linux/arm64")
    return {arch: path for arch, (_, path) in chosen.items()}


def check_qualification(record, arch, staged, commit, version):
    require(isinstance(record, dict), f"malformed qualification: {arch}")
    require(record.get("passed") is True and record.get("image_source") == "published",
            f"published images did not pass qualification: {arch}")
    require(record.get("commit") == commit, f"qualification names another commit: {arch}")
    require(record.get("requested_images") == staged, f"qualification used other image references: {arch}")
    images = record.get("images")
    require(isinstance(images, dict), f"malformed qualification: {arch}")
    platforms = {}
    for role, ref in staged.items():
        image = images.get(role)
        require(isinstance(image, dict), f"malformed qualification: {arch}")
        require(image.get("registry_digest") == ref.split("@", 1)[1], f"qualified {role} digest differs from the staged index: {arch}")
        require((image.get("os"), image.get("architecture")) == ("linux", ARCHITECTURES[arch]),
                f"qualified {role} image has another platform: {arch}")
        require(image.get("version") == version, f"qualified {role} image has another version: {arch}")
        require(isinstance(image.get("platform_manifest_digest"), str) and DIGEST.fullmatch(image["platform_manifest_digest"]),
                f"malformed qualification: {arch}")
        platforms[role] = image["platform_manifest_digest"]
    return platforms


def assemble(dist, refs, evidence, output, *, repository, tag, commit, run_id):
    version = identity(repository, tag, commit)
    require(isinstance(run_id, str) and re.fullmatch(r"[1-9][0-9]{0,19}", run_id), "invalid run ID")
    wheel, sdist, manifest_name = names(version)
    require({path.name for path in dist.iterdir()} == {wheel, sdist}, "DIST must contain only the matching wheel and sdist")
    hashes = {name: file_sha256(dist / name) for name in (wheel, sdist)}
    staged = staged_refs(refs, repository, version)

    platforms = {role: {} for role in IMAGES}
    for arch, path in sorted(latest_evidence(evidence).items()):
        qualified = check_qualification(load(path / "images" / "qualification.json"), arch, staged, commit, version)
        for role, digest in qualified.items():
            platforms[role][f"linux/{ARCHITECTURES[arch]}"] = digest
        if arch == "X64":
            record = load(path / "dist" / "distribution.json")
            require(isinstance(record, dict) and record.get("source") == "pypi" and record.get("result") == "passed",
                    "the public PyPI files did not pass qualification")
            require(record.get("version") == version and record.get("commit") == commit,
                    "PyPI qualification names another version or commit")
            require(record.get("sha256") == hashes, "PyPI files differ from the qualified wheel and sdist")

    manifest = {
        "schema": 1,
        "repository": repository,
        "tag": tag,
        "version": version,
        "commit": commit,
        "workflow": WORKFLOW,
        "run": f"https://github.com/{repository}/actions/runs/{run_id}",
        "distributions": {name: {"sha256": digest} for name, digest in hashes.items()},
        "images": {role: {"repository": ref.split("@", 1)[0], "digest": ref.split("@", 1)[1], "tag": version,
                          "platforms": platforms[role]} for role, ref in staged.items()},
    }
    output.mkdir(parents=True, exist_ok=True)
    require(not any(output.iterdir()), "OUTPUT must be empty")
    for name in (wheel, sdist):
        shutil.copyfile(dist / name, output / name)
        require(file_sha256(output / name) == hashes[name], f"copied file differs: {name}")
    (output / SUMS).write_text(sums_text(hashes), encoding="ascii", newline="\n")
    (output / manifest_name).write_text(canonical(manifest), encoding="ascii", newline="\n")
    return manifest


def verify(directory, *, repository, tag, commit, same_as=None):
    """Check a downloaded set of release assets against the expected source identity.

    With `same_as`, every asset must also be byte-identical to the file of that name there (the attested set).
    """
    version = identity(repository, tag, commit)
    wheel, sdist, manifest_name = names(version)
    require({path.name for path in directory.iterdir()} == {wheel, sdist, SUMS, manifest_name},
            "release assets are not exactly the wheel, sdist, SHA256SUMS and release manifest")
    manifest = load(directory / manifest_name)
    require(isinstance(manifest, dict) and manifest.get("schema") == 1, "unsupported release manifest")
    for key, expected in (("repository", repository), ("tag", tag), ("version", version), ("commit", commit),
                          ("workflow", WORKFLOW)):
        require(manifest.get(key) == expected, f"release manifest names another {key}")
    distributions = manifest.get("distributions")
    require(isinstance(distributions, dict) and set(distributions) == {wheel, sdist}, "release manifest lists other files")
    images = manifest.get("images")
    require(isinstance(images, dict) and set(images) == set(IMAGES), "release manifest lists other images")
    for role, image in images.items():
        require(isinstance(image, dict) and image.get("repository") == image_repository(repository, role)
                and isinstance(image.get("digest"), str) and DIGEST.fullmatch(image["digest"])
                and image.get("tag") == version, f"release manifest has an invalid {role} image")
    sums = parse_sums(regular(directory / SUMS, SMALL).read_text(encoding="ascii", errors="replace"), (wheel, sdist))
    for name in (wheel, sdist):
        entry = distributions[name]
        require(isinstance(entry, dict) and entry.get("sha256") == sums[name], f"{SUMS} and the release manifest differ: {name}")
        require(file_sha256(directory / name) == sums[name], f"SHA-256 differs from the release evidence: {name}")
    require(regular(directory / manifest_name, SMALL).read_text(encoding="ascii", errors="replace") == canonical(manifest),
            "release manifest is not in canonical form")
    if same_as is not None:
        for name in (wheel, sdist, SUMS, manifest_name):
            require(file_sha256(directory / name) == file_sha256(same_as / name),
                    f"release asset differs from the attested file: {name}")
    return manifest


def check_attestation(path, *, repository, tag, commit, sha256):
    """Check `gh attestation verify --format json` output against the certificate identity and subject."""
    identity(repository, tag, commit)
    require(isinstance(sha256, str) and SHA256.fullmatch(sha256), "invalid subject digest")
    results = load(path, 16 * SMALL)
    require(isinstance(results, list) and results, "no verified attestation")
    workflow = f"https://github.com/{repository}/{WORKFLOW}@refs/tags/{tag}"
    expected = {"issuer": ISSUER, "sourceRepositoryURI": f"https://github.com/{repository}",
                "sourceRepositoryDigest": commit, "sourceRepositoryRef": f"refs/tags/{tag}",
                "buildSignerURI": workflow, "buildSignerDigest": commit, "githubWorkflowTrigger": "push",
                "runnerEnvironment": "github-hosted"}
    for result in results:
        verified = result.get("verificationResult") if isinstance(result, dict) else None
        require(isinstance(verified, dict), "malformed attestation result")
        signature = verified.get("signature")
        certificate = signature.get("certificate") if isinstance(signature, dict) else None
        statement = verified.get("statement")
        require(isinstance(certificate, dict) and isinstance(statement, dict), "malformed attestation result")
        for key, value in expected.items():
            require(certificate.get(key) == value, f"attestation certificate names another {key}")
        require(statement.get("predicateType") == PREDICATE, "attestation has another predicate type")
        subjects = statement.get("subject")
        require(isinstance(subjects, list) and any(isinstance(s, dict) and isinstance(s.get("digest"), dict)
                                                   and s["digest"].get("sha256") == sha256 for s in subjects),
                "attestation does not cover the subject digest")
    return len(results)


def plan_uploads(assets, directory, *, draft):
    """Compare GitHub's release asset list with the local files: never replace an uploaded asset."""
    require(isinstance(assets, list), "malformed release asset list")
    local = {path.name: path for path in directory.iterdir()}
    actions = []
    seen = set()
    for asset in assets:
        require(isinstance(asset, dict) and isinstance(asset.get("name"), str), "malformed release asset list")
        name = asset["name"]
        require(name in local, f"release has an unexpected asset: {name}")
        require(name not in seen, f"release lists an asset twice: {name}")
        seen.add(name)
        if asset.get("state") != "uploaded":
            # An interrupted upload leaves an incomplete asset. Only a draft's incomplete asset may be removed.
            require(draft is True, f"published release has an incomplete asset: {name}")
            require(isinstance(asset.get("id"), int), "malformed release asset list")
            actions.append(("delete", str(asset["id"])))
            actions.append(("upload", name))
            continue
        require(asset.get("digest") == "sha256:" + file_sha256(local[name]),
                f"release asset differs from the qualified file and is never replaced: {name}")
    actions.extend(("upload", name) for name in sorted(local) if name not in seen)
    return actions


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--repository", required=True, help="GitHub owner/repository")
    common.add_argument("--tag", required=True, help="release tag, v<version>")
    common.add_argument("--commit", required=True, help="full source commit SHA")

    build = commands.add_parser("assemble", parents=[common], help="write SHA256SUMS, the manifest and both files")
    build.add_argument("--dist", type=Path, required=True)
    build.add_argument("--refs", type=Path, required=True)
    build.add_argument("--evidence", type=Path, required=True, help="directory of published-evidence-* artifacts")
    build.add_argument("--run-id", required=True)
    build.add_argument("--output", type=Path, required=True)

    check = commands.add_parser("verify", parents=[common], help="verify downloaded release assets")
    check.add_argument("directory", type=Path)
    check.add_argument("--same-as", type=Path, help="require byte-identical files in this directory")

    attestation = commands.add_parser("check-attestation", parents=[common], help="check gh attestation verify JSON")
    attestation.add_argument("result", type=Path)
    attestation.add_argument("--sha256", required=True, help="subject SHA-256 (hexadecimal)")

    uploads = commands.add_parser("plan-uploads", help="print delete/upload actions for a release")
    uploads.add_argument("assets", type=Path, help="JSON from GET /repos/{owner}/{repo}/releases/{id}/assets")
    uploads.add_argument("directory", type=Path)
    uploads.add_argument("--draft", choices=("true", "false"), required=True)
    uploads.add_argument("--complete", action="store_true", help="fail unless nothing remains to upload")

    args = parser.parse_args(argv)
    try:
        if args.command == "assemble":
            assemble(args.dist, args.refs, args.evidence, args.output, repository=args.repository, tag=args.tag,
                     commit=args.commit, run_id=args.run_id)
        elif args.command == "verify":
            verify(args.directory, repository=args.repository, tag=args.tag, commit=args.commit, same_as=args.same_as)
        elif args.command == "check-attestation":
            check_attestation(args.result, repository=args.repository, tag=args.tag, commit=args.commit,
                              sha256=args.sha256)
        else:
            actions = plan_uploads(load(args.assets, 4 * SMALL), args.directory, draft=args.draft == "true")
            require(not (args.complete and actions), "release assets are incomplete")
            for action, value in actions:
                print(action, value)
    except (EvidenceError, OSError) as exc:
        reason = str(exc) if isinstance(exc, EvidenceError) else f"cannot read an input ({type(exc).__name__})"
        parser.exit(1, f"release evidence check failed: {reason}\n")
    if args.command != "plan-uploads":
        print(f"{args.command}: passed")


if __name__ == "__main__":
    sys.exit(main())
