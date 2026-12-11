"""Qualify the core wheel built from the sdist, or those exact bytes on public PyPI."""
import argparse
import hashlib
import json
import os
import re
import runpy
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from email.parser import BytesParser
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import urlopen


ROOT = Path(__file__).resolve().parents[2]
PACKAGE = ROOT / "crab_risk_scan"
PROJECT = "crab-risk-scan"
# PyPI's JSON API can answer 404 or list only some files for minutes after an upload. Wait about 9 minutes in
# total before treating the release as absent or incomplete; a differing hash never waits.
PUBLISH_DELAYS = (5, 10, 20, 30, 45, 60, 60, 60, 60, 60, 60, 60)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def published(version, hashes, directory, urls, *, allow_partial=False, delays=()):
    for delay in (*delays, None):
        try:
            response = urlopen(f"https://pypi.org/pypi/{PROJECT}/{version}/json", timeout=60)
        except HTTPError as exc:
            exc.close()
            if exc.code != 404:
                raise
            if allow_partial:
                return
            require(delay is not None, f"PyPI has no release {version}")
            time.sleep(delay)
            continue
        with response:
            release = json.load(response)
        require(release["info"]["version"] == version and release["info"]["name"] == PROJECT,
                "PyPI returned a different project or version")
        names = [item["filename"] for item in release["urls"]]
        require(len(names) == len(set(names)) and set(names) <= hashes.keys(), "unexpected PyPI files")
        for item in release["urls"]:
            require(not item["yanked"] and item["digests"]["sha256"] == hashes[item["filename"]],
                    f"PyPI file yanked or SHA-256 differs from build: {item['filename']}")
        if allow_partial or set(names) == hashes.keys():
            break
        require(delay is not None, "PyPI release is incomplete")
        time.sleep(delay)
    for item in release["urls"]:
        name, url = item["filename"], item["url"]
        require(url.startswith("https://files.pythonhosted.org/"), f"not a public PyPI download: {url}")
        with urlopen(url, timeout=60) as response, (directory / name).open("xb") as stream:
            shutil.copyfileobj(response, stream)
        require(sha256(directory / name) == hashes[name], f"downloaded SHA-256 differs from build: {name}")
        urls[name] = url


def resources(root, sdist, version):
    prefix = f"crab_risk_scan-{version}"
    static = root / "server/static"
    html = (static / "index.html").read_text(encoding="utf-8")
    assets = re.findall(r'(?:src|href)="(/assets/[\w.-]+)"', html)
    require('<div id="root">' in html and any(asset.endswith(".js") for asset in assets)
            and any(asset.endswith(".css") for asset in assets), "missing built WebUI entry points")
    data = [PACKAGE / "opengrep-v1.yml", PACKAGE / "engines.lock.json", *PACKAGE.glob("schemas/*.json"),
            *PACKAGE.glob("engines/*")]
    with tarfile.open(sdist, "r:gz") as archive:
        with archive.extractfile(f"{prefix}/PKG-INFO") as stream:
            metadata = BytesParser().parse(stream, headersonly=True)
        require((metadata["Name"], metadata["Version"]) == (PROJECT, version), "incorrect sdist metadata")
        for path in data:
            installed = root / path.relative_to(PACKAGE)
            require(installed.read_bytes() == path.read_bytes(), f"incorrect installed resource: {path.name}")
        files = [root / path.relative_to(PACKAGE) for path in data]
        files.extend([static / "index.html", *(static / asset.lstrip("/") for asset in assets)])
        for path in files:
            relative = path.relative_to(root).as_posix()
            with archive.extractfile(f"{prefix}/crab_risk_scan/{relative}") as stream:
                require(path.stat().st_size and hashlib.file_digest(stream, "sha256").hexdigest() == sha256(path),
                        f"empty or inconsistent packaged resource: {relative}")


def smoke(directory, wheel, sdist, version, evidence):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PYTHON", "PIP_", "CRAB_"))}
    env.update(PIP_CONFIG_FILE=os.devnull, PYTHONNOUSERSITE="1", PYTHONSAFEPATH="1")

    def run(*args, expected=0):
        result = subprocess.run(args, cwd=directory, env=env, stdout=subprocess.PIPE, text=True, check=False)
        require(result.returncode == expected, f"{args} returned {result.returncode} (expected {expected}): {result.stdout}")
        return result.stdout.strip()

    venv = directory / "venv"
    run(sys.executable, "-I", "-m", "venv", venv)
    bin_dir = venv / ("Scripts" if os.name == "nt" else "bin")
    python = bin_dir / ("python.exe" if os.name == "nt" else "python")
    cli = bin_dir / (PROJECT + (".exe" if os.name == "nt" else ""))
    pip = (python, "-I", "-m", "pip", "--disable-pip-version-check", "--no-cache-dir")
    run(*pip, "install", "--no-index", "--no-deps", wheel)
    run(*pip, "check")
    identity = run(python, "-I", "-c", "import importlib.metadata as m, crab_risk_scan as c; "
                   "print(m.version('crab-risk-scan'), c.__version__)")
    require(identity == f"{version} {version}", "incorrect installed version")
    rules = Path(run(cli, "rules")).resolve()
    require(rules.is_relative_to(venv) and rules.name == "opengrep-v1.yml", "rules not from installed wheel")
    resources(rules.parent, sdist, version)

    fixture = directory / "fixture"
    fixture.mkdir()
    (fixture / "Dockerfile").write_text("FROM scratch\nUSER 0\n", encoding="utf-8")
    report = evidence / "scan.json"
    run(cli, "scan", fixture, "--engines", "none", "--output", report, expected=1)
    doc = json.loads(report.read_bytes())
    require(not doc["errors"] and doc["policy"]["passed"] is False and
            [item["rule"] for item in doc["findings"]] == ["CRAB-CTR-001"], "unexpected core scan result")
    gate = json.loads(run(cli, "gate", report, "--fail-on", "high"))
    require(gate["passed"] is True and gate["minimum_severity"] == "high", "unexpected re-evaluated policy")
    (evidence / "gate.json").write_text(json.dumps(gate, indent=2) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dist", type=Path)
    parser.add_argument("evidence", type=Path)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--preflight", action="store_true", help="verify any files already on PyPI before upload")
    modes.add_argument("--published", action="store_true", help="download both exact artifacts from public PyPI")
    args = parser.parse_args()
    dist, evidence = args.dist.resolve(), args.evidence.resolve()
    require(not dist.is_relative_to(evidence) and not evidence.is_relative_to(dist), "DIST and EVIDENCE must be separate")
    evidence.mkdir(parents=True, exist_ok=True)
    require(not any(evidence.iterdir()), "EVIDENCE must be empty")
    version = runpy.run_path(str(PACKAGE / "__init__.py"))["__version__"]
    run_id = os.environ.get("GITHUB_RUN_ID")
    run_url = (f"{os.environ['GITHUB_SERVER_URL']}/{os.environ['GITHUB_REPOSITORY']}/actions/runs/{run_id}"
               f"/attempts/{os.environ['GITHUB_RUN_ATTEMPT']}" if run_id else None)
    record = {"source": "pypi" if args.published or args.preflight else "build", "version": version, "result": "failed",
              "commit": os.environ.get("GITHUB_SHA"), "run_url": run_url}
    try:
        wheel = f"crab_risk_scan-{version}-py3-none-any.whl"
        sdist = f"crab_risk_scan-{version}.tar.gz"
        require({p.name for p in dist.iterdir()} == {wheel, sdist}, "DIST must contain only the matching wheel and sdist")
        hashes = record["sha256"] = {name: sha256(dist / name) for name in (wheel, sdist)}
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp).resolve()
            require(not work.is_relative_to(ROOT), "temporary install must be outside checkout")
            if args.published or args.preflight:
                published(version, hashes, work, record.setdefault("download_urls", {}), allow_partial=args.preflight,
                          delays=PUBLISH_DELAYS if args.published else ())
                dist = work
            if not args.preflight:
                smoke(work, dist / wheel, dist / sdist, version, evidence)
        record["result"] = "passed"
    finally:
        (evidence / "distribution.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
