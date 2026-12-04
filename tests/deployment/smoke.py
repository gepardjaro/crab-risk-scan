"""Exercise locally built or digest-pinned operator images and write qualification evidence."""
import argparse
import hashlib
import ipaddress
import json
import os
import platform
import re
import runpy
import shutil
import subprocess
import tempfile
import uuid
from pathlib import Path

from compose_checks import ROOT, run_stack


def output(*args):
    return subprocess.check_output(args, text=True, cwd=ROOT).strip()


def run(*args):
    subprocess.run(args, cwd=ROOT, check=True)


def build(role, image, evidence):
    dockerfile = ROOT / f"deployments/docker/{role}.Dockerfile"
    args = ["INSTALL_PWSH=true", "PREFETCH_DB=true"] if role == "scanner" else []
    metadata = evidence / f"{role}-build.json"
    command = ["docker", "buildx", "build", "--load", "--provenance=false", "--progress=plain",
               "--metadata-file", str(metadata), "-f", str(dockerfile), "-t", image]
    for arg in args:
        command.extend(["--build-arg", arg])
    run(*command, ".")
    built = json.loads(metadata.read_text())
    digest = built["containerimage.digest"]
    assert digest.startswith("sha256:")
    # The containerd image store reports the image manifest; the classic store reports the image config.
    if (built.get("containerimage.descriptor") or {}).get("digest") == digest:
        kind = "manifest"
    elif built.get("containerimage.config.digest") == digest:
        kind = "config"
    else:
        raise RuntimeError(f"cannot tell whether {digest} identifies the {role} image manifest or config")
    return {"build_digest": digest, "build_digest_kind": kind,
            "image_id": output("docker", "image", "inspect", "-f", "{{.Id}}", image),
            "build_args": args, "dockerfile": str(dockerfile.relative_to(ROOT)),
            "base_images": [line.split("=", 1)[1] for line in dockerfile.read_text().splitlines()
                            if line.startswith("ARG ") and "_IMAGE=" in line]}


def image_ref(value):
    # Docker repository path components; a registry (including its optional port) precedes the path.
    component = r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
    label = r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
    host = rf"(?:{label}(?:\.{label})*|\[[A-Fa-f0-9:]+\])"
    repository = rf"(?:{host}(?::[0-9]+)?/)?{component}(?:/{component})*"
    if not re.fullmatch(rf"{repository}@sha256:[0-9a-f]{{64}}", value) or len(value.split("@")[0]) > 255:
        raise argparse.ArgumentTypeError("expected REPO@sha256:<64 lowercase hexadecimal digits> (no tag)")
    if value.startswith("["):
        try:
            ipaddress.IPv6Address(value[1:value.index("]")])
        except ValueError as exc:
            raise argparse.ArgumentTypeError("invalid IPv6 registry address") from exc
    return value


def pull(image, native):
    run("docker", "pull", "--platform", native, image)
    info, = json.loads(output("docker", "image", "inspect", image))
    repo, digest = image.split("@")
    if f"{info['Os']}/{info['Architecture']}" != native:
        raise RuntimeError(f"pulled image is not the native {native} image: {image}")
    if not any(ref.endswith("@" + digest) for ref in info["RepoDigests"]):
        raise RuntimeError(f"pulled image does not list the requested registry digest: {image}")
    # On a containerd-backed daemon .Id can be the index, not the platform config.
    # Fetch only manifest metadata by digest (no layers and no build).
    inspect = ("docker", "buildx", "imagetools", "inspect", "--raw")
    index = json.loads(output(*inspect, image))
    children = index.get("manifests", [])
    platforms = {(p.get("os"), p.get("architecture")) for m in children if (p := m.get("platform"))}
    if not {("linux", "amd64"), ("linux", "arm64")} <= platforms:
        raise RuntimeError(f"release index lacks linux/amd64 or linux/arm64: {image}")
    candidates = [m for m in children if m.get("platform", {}).get("os") == info["Os"]
                  and m["platform"].get("architecture") == info["Architecture"]]
    if len(candidates) != 1:
        candidates = [m for m in candidates if m["platform"].get("variant") == info.get("Variant")]
    if len(candidates) != 1:
        raise RuntimeError(f"cannot identify a unique pulled platform for {image}")
    manifest_digest = candidates[0]["digest"]
    manifest = json.loads(output(*inspect, f"{repo}@{manifest_digest}"))
    config_digest = manifest["config"]["digest"]
    if info["Id"] not in (digest, manifest_digest, config_digest):
        raise RuntimeError(f"local image ID does not match the pulled artifact: {image}")
    return {"pulled_ref": image, "registry_digest": digest, "image_id": info["Id"],
            "platform_manifest_digest": manifest_digest, "config_digest": config_digest,
            "os": info["Os"], "architecture": info["Architecture"]}


def offline(image, directory, evidence):
    dependencies = directory / "dependencies"
    dependencies.mkdir()
    (dependencies / "requirements.txt").write_text("requests==2.19.0\n")
    args = ["docker", "run", "--rm", "--network", "none", "-v", f"{dependencies}:/target:ro",
            image, "scan", "/target", "--engines", "trivy,osv-scanner"]
    result = subprocess.run(args, stdout=subprocess.PIPE, check=False)
    assert result.returncode == 1, f"offline scan returned {result.returncode} (expected policy exit 1): {result.stdout[-1500:]}"
    report = json.loads(result.stdout)
    expected = {"trivy", "osv"}
    assert not report["errors"] and report["policy"]["passed"] is False
    assert {r["producer"] for r in report["imports"]} == expected
    assert all(r["origin"] == "engine" and r["status"] == "complete" and r["producer_version"]
               for r in report["imports"]), report["imports"]
    findings = report["findings"]
    assert {f["producer"] for f in findings} == expected
    assert all((f["package"]["name"], f["package"]["version"]) == ("requests", "2.19.0") for f in findings)
    (evidence / "offline-report.json").write_bytes(result.stdout)
    # The advisory databases roll independently of the pinned scanner binary. Identify the exact snapshot.
    script = ("import hashlib,json,pathlib; root=pathlib.Path('/opt/crab/cache'); "
              "print(json.dumps({str(p.relative_to(root)):hashlib.file_digest(p.open('rb'),'sha256').hexdigest() "
              "for p in sorted(root.rglob('*')) if p.is_file()}))")
    hashes = json.loads(output("docker", "run", "--rm", "--network", "none", "--entrypoint", "python", image, "-c", script))
    assert hashes
    (evidence / "database-sha256.json").write_text(json.dumps(hashes, indent=2) + "\n")
    return report


def git_pinning(image, project):
    fixture = ROOT / "tests/deployment/git_fixture.py"
    network, server = project + "-git", project + "-origin"
    opts = ["--network", network, "-v", f"{fixture}:/fixture.py:ro", "--entrypoint", "python"]
    run("docker", "network", "create", "--internal", network)
    try:
        run("docker", "run", "-d", "--name", server, "--network-alias", "crab-git.test", *opts,
            image, "/fixture.py", "serve")
        try:
            return output("docker", "run", "--rm", *opts, image, "/fixture.py", "checkout")
        finally:
            run("docker", "rm", "-f", server)
    finally:
        run("docker", "network", "rm", network)


def check_dependencies(images, results):
    lock = json.loads((ROOT / "crab_risk_scan/engines.lock.json").read_text())
    venvs = [(role, "/opt/crab/venv") for role in images]
    venvs.extend(("scanner", f"/opt/crab/engines/venvs/{name}") for name, engine in lock["engines"].items()
                 if engine["install"] == "pip")
    for role, venv in venvs:
        result = subprocess.run(["docker", "run", "--rm", "--network", "none", "--entrypoint",
                                 f"{venv}/bin/python", images[role], "-m", "pip", "check"],
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        results.append({"role": role, "venv": venv, "exit": result.returncode, "output": result.stdout.strip()})
    failures = [f"{r['role']}:{r['venv']}" for r in results if r["exit"] != 0]
    if failures:
        raise RuntimeError(f"pip check failed in {', '.join(failures)}; see qualification.json")


def check_engines(image, record):
    """Every engine in the scanner image must report the version pinned by the release checkout."""
    rows = json.loads(output("docker", "run", "--rm", "--network", "none", image, "engines", "--json"))
    record["engines"] = rows
    drift = [f"{row['name']}: {row['status']}" for row in rows if row["status"] != "ok"]
    expected = json.loads((ROOT / "crab_risk_scan/engines.lock.json").read_text())["engines"]
    seen = set()
    for row in rows:
        name = row["name"]
        if name in seen or name not in expected:
            drift.append(f"duplicate or unexpected engine: {name}")
        elif row["pinned"] != expected[name]["version"] or row["version"] != expected[name]["version"]:
            drift.append(f"{name}: expected {expected[name]['version']}, got {row['version']}")
        seen.add(name)
    drift.extend(f"missing engine: {name}" for name in sorted(expected.keys() - seen))
    if drift:
        raise RuntimeError("scanner engines differ from the lock: " + ", ".join(drift))


def main(evidence, supplied=None, *, verify_dependencies=False):
    if not __debug__:
        raise RuntimeError("deployment qualification requires Python assertions; disable optimization")
    evidence.mkdir(parents=True, exist_ok=False)
    project = "crab-smoke-" + uuid.uuid4().hex[:12]
    images = supplied or {role: project + ":" + role for role in ("server", "scanner")}
    inputs = ["compose.yaml", "pyproject.toml", "web/package-lock.json", "crab_risk_scan/engines.lock.json",
              *[str(p.relative_to(ROOT)) for p in sorted((ROOT / "deployments/docker").glob("requirements-*.txt"))],
              *[str(p.relative_to(ROOT)) for p in sorted((ROOT / "crab_risk_scan/engines").glob("*-requirements.txt"))]]
    record = {"image_source": "published" if supplied else "local_build", "architecture": platform.machine(),
              "images": {}, "tests": {}, "passed": False}
    if supplied:
        record["requested_images"] = supplied
    if os.getenv("GITHUB_RUN_ID"):
        record["ci_run"] = (f"{os.environ['GITHUB_SERVER_URL']}/{os.environ['GITHUB_REPOSITORY']}"
                            f"/actions/runs/{os.environ['GITHUB_RUN_ID']}/attempts/{os.environ['GITHUB_RUN_ATTEMPT']}")
    try:
        record["commit"] = output("git", "rev-parse", "HEAD")
        record["docker"] = output("docker", "--version")
        record["compose"] = output("docker", "compose", "version")
        record["buildx"] = output("docker", "buildx", "version")
        record["input_sha256"] = {p: hashlib.sha256((ROOT / p).read_bytes()).hexdigest() for p in inputs}
        if supplied:
            record["docker_platform"] = output("docker", "version", "--format", "{{.Server.Os}}/{{.Server.Arch}}")
        for role, image in images.items():
            record["images"][role] = pull(image, record["docker_platform"]) if supplied else build(role, image, evidence)
        if supplied or verify_dependencies:
            expected = runpy.run_path(str(ROOT / "crab_risk_scan/__init__.py"))["__version__"]
            for role, image in images.items():
                version = output("docker", "run", "--rm", "--network", "none", "--entrypoint", "/opt/crab/venv/bin/python",
                                 image, "-I", "-c", "from importlib.metadata import version; print(version('crab-risk-scan'))")
                record["images"][role]["version"] = version
                if version != expected:
                    raise RuntimeError(f"{role}: expected CRAB {expected}, found {version}")
            check_engines(images["scanner"], record["images"]["scanner"])
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            report = offline(images["scanner"], directory, evidence)
            record["tests"]["network_none"] = {"exit": 1, "findings": len(report["findings"]),
                                                "engines": ["trivy", "osv"]}
            run("docker", "run", "--rm", "--network", "none", "-v", f"{ROOT / 'tests'}:/checks:ro",
                "--entrypoint", "python", images["scanner"], "-m", "unittest", "discover",
                "-s", "/checks", "-p", "test_container_scan.py", "-v")
            record["tests"]["container_configuration_network_none"] = {"commands": ["scan", "ci"], "passed": True}
            # Docker exposes the mounted directory's own mode to the non-root API and worker.
            # Keep the private TemporaryDirectory outside the mount.
            scan_root = directory / "scan"
            scan_root.mkdir()
            scan_root.chmod(0o755)
            target = scan_root / "inventory"
            shutil.copytree(ROOT / "examples/inventory", target)
            shutil.copy(ROOT / "examples/demo/client.py", target)
            env = dict(os.environ, SMOKE_SERVER_IMAGE=images["server"], SMOKE_SCANNER_IMAGE=images["scanner"])
            ids = {role: {data[key] for key in ("image_id", "config_digest", "platform_manifest_digest", "registry_digest")}
                   for role, data in record["images"].items()} if supplied else None
            for backend in ("sqlite", "postgres"):
                record["tests"][backend] = run_stack(backend, project + "-" + backend, env, scan_root, report, ids)
            record["tests"]["git_pinning"] = git_pinning(images["scanner"], project)
            # Use the same installed scanner and image digest as the database-backed check.
            milestone = evidence / "milestone"
            milestone.mkdir()
            run("docker", "run", "--rm", "--network", "none", "--user", f"{os.getuid()}:{os.getgid()}",
                "-e", "HOME=/tmp", "-v", f"{ROOT / 'tests/deployment'}:/checks:ro",
                "-v", f"{milestone}:/evidence", "--entrypoint", "python", images["scanner"],
                "-I", "/checks/milestone.py", "/evidence/reports")
            record["tests"]["milestone_pairs"] = "passed"
        if verify_dependencies:
            record["tests"]["pip_check"] = []
            check_dependencies(images, record["tests"]["pip_check"])
            run("docker", "run", "--rm", "--network", "none", "--entrypoint",
                "/opt/crab/engines/venvs/checkov/bin/python", images["scanner"], "-I", "-c",
                "from checkov.terraform.graph_builder.variable_rendering.safe_eval_functions import evaluate; "
                "assert evaluate('1 + 2') == 3")
            record["tests"]["checkov_terraform_expression"] = "passed"
        record["passed"] = True
    finally:
        (evidence / "qualification.json").write_text(json.dumps(record, indent=2) + "\n")
        if not supplied and "docker" in record:
            for image in images.values():
                subprocess.run(["docker", "image", "rm", image], check=False)
    print(json.dumps(record["tests"], indent=2))


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path, help="new directory for image evidence, reports and test results")
    parser.add_argument("--check-dependencies", action="store_true",
                        help="also run offline pip check in the application and pip engine environments")
    for role in ("scanner", "server"):
        parser.add_argument(f"--{role}-image", type=image_ref, metavar="REPO@sha256:DIGEST",
                            help=f"pull this exact published {role} image instead of building")
    args = parser.parse_args(argv)
    if (args.scanner_image is None) != (args.server_image is None):
        parser.error("--scanner-image and --server-image must be supplied together")
    return args


if __name__ == "__main__":
    args = parse_args()
    supplied = {"server": args.server_image, "scanner": args.scanner_image} if args.server_image else None
    main(args.evidence.resolve(), supplied, verify_dependencies=args.check_dependencies)
