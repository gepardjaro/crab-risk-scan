# CI runner

`crab-risk-scan ci` runs the same scan as `scan`, writes a fixed artifact folder and reports the result through the CI platform. It exits with the policy result. The runner works offline. Connected mode adds an upload to a CRAB server.

For a walkthrough from a first local scan to a finding in a pull request, follow the [code-owner guide](guides/code-owners.md).

```sh
crab-risk-scan ci . --policy .crab/policy.json --exceptions .crab/exceptions.json --sbom
```

## Usage

`ci` accepts every `scan` flag: engine selection, saved-report imports, `--policy`, `--exceptions`, `--fail-on`, `--new-since`, `--epss`, `--kev`, `--cache-dir`, `--engine-path`, `--sbom`, `--dependency-graph`, `--derive-dependency-paths`, `--advisory-symbols` and the rest. Run `crab-risk-scan ci --help` for the full list. `ci` refuses an `--advisory-symbols` file inside the CI workspace, even outside the scanned subdirectory: keep the metadata in trusted storage outside the checkout. The runner adds these flags:

| Flag | Default | Effect |
|---|---|---|
| `--output-dir DIR` | `crab-results` | Artifact folder |
| `--server URL` | none | CRAB server base URL. Enables connected mode and requires `--project`. Must use `https`, except for a loopback address (`localhost`, `127.0.0.1` or `::1`), because the bearer token would otherwise cross the network unencrypted. |
| `--project KEY` | none | Server project that receives the scan |
| `--token TOKEN` | `CRAB_TOKEN` | API token with the `scan:upload` scope. Prefer the environment variable, because command lines appear in process listings. |
| `--annotations N` | 50 | Maximum number of unsuppressed findings shown as annotations or console lines |
| `--no-fail` | off | Exit 0 when the policy fails. Incomplete scans still exit 2. |
| `--require-upload` | off | Exit 2 when the upload fails. Without it, an upload failure is a warning. |
| `--format vex\|docx` | none | Also write `report.vex.json` or `report.docx` into the folder |
| `--output FILE` | none | Write an additional report file. The format follows the file name. |
| `--template NAME` | technical | `technical`, `executive` or a `.docx` file for the Markdown, HTML and DOCX reports |
| `--keep-raw DIR` | none | [Keep raw engine reports](integrations.md#keeping-raw-engine-reports) for debugging. DIR must be new and outside the artifact folder, the cache and the checkout, and no folder on its path may be a link inside the checkout. Never publish it. |

For [ownership](reporting.md#ownership), `--service-map` and `--codeowners auto` work as with `scan`, but the ownership root defaults to the CI workspace (`GITHUB_WORKSPACE`, `CI_PROJECT_DIR`, `BUILD_SOURCESDIRECTORY` or `WORKSPACE`) when it contains the scanned directory. A monorepo job that scans `services/payments` therefore matches the repository's CODEOWNERS and service map paths from the checkout root. Pass `--ownership-root` to choose another root.

Install CRAB in a trusted environment and run the installed command from outside the target checkout's import path. The scanner image does this for you.

Set `CRAB_CREDENTIAL_KEY` (64 hex characters) from the CI secret store, as you would `CRAB_TOKEN`. Without a valid key at scan time, credential findings (all `secrets` findings, Bandit B105, B106 and B107, and `crab/CRAB-BUILD-002`) get no credential identity: `--exceptions` and server exceptions never suppress them, and a `--new-since` baseline or a new-only gate treats them as new. The key is needed in standalone and connected mode. When credential findings lack an identity or the key is malformed, the report records it in a top-level [`credential_identity`](reporting.md#credential-identity) object and the console summary prints a `Credential identity:` line. Use the same key for every scan of a project, including the server's workers, because a different key changes every credential fingerprint: the earlier credential stays unverified when the same producer still reports credentials and key continuity is uncertain. See [coverage](coverage.md) and the [server workers](server.md#workers).

## Artifacts

| File | Content |
|---|---|
| `report.json` | Schema-3 report |
| `report.sarif` | SARIF 2.1.0 for GitHub code scanning, GitLab Ultimate and Azure DevOps |
| `report.md` | Markdown report, also used as the job summary |
| `report.html` | Standalone HTML report |
| `report.csv` | One row per finding |
| `gl-code-quality-report.json` | GitLab Code Quality report |
| `sbom.cdx.json` | CycloneDX SBOM, with `--sbom` or a single-image `--image-sbom` |
| `sbom-image-<digest>.cdx.json`, `sbom-image-<digest>.spdx.json` | One SBOM per scanned image, with [per-image `--image-sbom`](integrations.md#per-image-sbom-inventories-87); the console summary adds one `Image inventory` line per image |
| `crab-run.json` | Run record: platform, run URL, start and finish times, `upload_id`, outputs, scan and final exit status, policy summary, severity counts and upload result |

Pass an existing directory as the scan target. If the target is missing, a file or a symbolic link, `ci` exits 2 before scanning and writes no artifacts, including `crab-run.json`. For a symlinked checkout, pass the real directory.

If a scan starts but fails before producing a report, `ci` writes `crab-run.json` with `scan_error` unless CRAB refuses the results folder itself. For example, an engine that refuses a temporary directory inside the checkout produces `"scan_error": "EngineError"`. Set the job's temporary directory outside the scan target. The run record never contains the token. `raw_error` is `null` or the reason `--keep-raw` could not keep the raw reports (exit 2).

The results folder and `--output` files must not pass through a link inside the checkout. A refused path fails the run with exit 2, even with `--no-fail`. See [output files and directories](reporting.md#output-files-and-directories).

## Platform detection

The runner fills `--revision`, `--branch` and `--repository` from the platform when they are not given. Values that fail validation are dropped. Credentials embedded in repository URLs are removed.

| Platform | Detected by | Revision | Branch | Repository | Run URL |
|---|---|---|---|---|---|
| GitHub Actions | `GITHUB_ACTIONS=true` | `GITHUB_SHA` | `GITHUB_HEAD_REF`, else the branch in `GITHUB_REF` | `GITHUB_SERVER_URL/GITHUB_REPOSITORY` | `.../actions/runs/GITHUB_RUN_ID/attempts/GITHUB_RUN_ATTEMPT` |
| GitLab CI | `GITLAB_CI=true` | `CI_COMMIT_SHA` | `CI_MERGE_REQUEST_SOURCE_BRANCH_NAME`, else `CI_COMMIT_BRANCH` | `CI_PROJECT_URL` | `CI_PIPELINE_URL` |
| Azure Pipelines | `TF_BUILD=True` | `BUILD_SOURCEVERSION` | `SYSTEM_PULLREQUEST_SOURCEBRANCH`, else `BUILD_SOURCEBRANCH` | `BUILD_REPOSITORY_URI` | `SYSTEM_COLLECTIONURI/SYSTEM_TEAMPROJECT/_build/results?buildId=BUILD_BUILDID` |
| Jenkins | `JENKINS_URL` | `GIT_COMMIT` | `CHANGE_BRANCH`, `BRANCH_NAME`, else `GIT_BRANCH` without `origin/` | `GIT_URL` (http and https only) | `BUILD_URL` |

Tag pipelines have no branch. When several variables are present, the order of the table decides.

## Platform output

| Platform | Output |
|---|---|
| GitHub Actions | `report.md` appended to `GITHUB_STEP_SUMMARY` (a compact summary when it exceeds the 1 MiB limit). `::error`, `::warning` and `::notice` annotations for critical and high, medium, and other findings. Outputs in `GITHUB_OUTPUT`. |
| Azure Pipelines | `##vso[task.logissue]` errors for critical and high findings, warnings for the rest. `##vso[task.uploadsummary]` with `report.md`. |
| GitLab CI | Console summary with the top findings. Code Quality and SARIF artifacts through the template. |
| Jenkins and local runs | Console summary with the top findings |

For Checkov, the CI summary separates engine completion from [framework coverage](coverage.md#checkov-framework-coverage). For example, an offline chart can be skipped in the same run that evaluates Kubernetes manifests. The skip alone does not change the exit status.

Annotation paths are relative to the checkout root (`GITHUB_WORKSPACE`, `BUILD_SOURCESDIRECTORY`), so subdirectory scans annotate the right files. Annotation data and properties are escaped, so file names and messages cannot inject workflow or logging commands. Console text has control characters replaced.

GitHub outputs: `exit-code`, `passed`, `actionable`, `suppressed`, `findings`, `errors`, one count per severity (`critical` ... `unknown`, unsuppressed only), `results-dir`, `json`, `sarif`, `markdown`, `html`, `csv`, `codequality`, `sbom`, `run`, `upload-status` (`uploaded`, `failed` or `not_configured`) and `scan-url`.

## Exit status

| Status | Meaning |
|---|---|
| 0 | Policy passed, or the policy failed with `--no-fail` |
| 1 | Policy failed |
| 2 | Incomplete: the report has errors, artifacts could not be written, the scan could not run, a usage error, or an upload failure with `--require-upload` |

Exit 2 takes precedence. `--no-fail` never hides an incomplete scan, including an engine that an [engine discovery policy](integrations.md#engine-discovery-policy) blocks. An invalid engine policy, or one inside the CI workspace, writes `crab-run.json` with `scan_error: engine_policy_invalid`.

Engine discovery policies belong where the repository cannot change them. `--engine-policy` and `CRAB_ENGINE_POLICY` in a workflow can only narrow the operator's policy, and a workflow that the repository controls can choose another image or leave out a mounted file. Bake `/etc/crab-risk-scan/engine-policy.json` into an operator-controlled scanner image or self-hosted runner, or run the scan from a required workflow; see [where enforcement lives](integrations.md#engine-discovery-policy). The templates have no engine policy input.

### Policy profiles

`ci` accepts `--profile ID` like `scan`, and evaluates every profile named in the policy's [`profiles` thresholds](profiles.md#thresholds). A threshold fails the run (exit 1) independently of `fail_on`:

```sh
crab-risk-scan ci . --policy .crab/policy.json --profile owasp-docker-2026-12-05 \
  --docker-bench /trusted/bench.log.json --docker-bench-target host:node-a --docker-bench-expect 2.3,4.1,5.4
```

The console summary adds one `Profile <id> (revision N): ...` line per evaluated profile with the control counts per status, and `report.md` and `report.html` add a "Policy profiles" section. Profile results are not a compliance determination: host and runtime controls need a saved Docker Bench assessment, and a control without that evidence stays `insufficient_evidence`.

## Trusted baselines

`--new-since` compares the scan with a baseline report. Policies with `new_only` gates fail only on findings that are not in the baseline, so the baseline decides what the gate ignores. A baseline from the scanned branch, a pull request or the checkout itself lets the code under review hide its own findings.

| Rule | Why |
|---|---|
| Take the baseline from a protected branch, for example a workflow artifact of the last `main` run | Only reviewed code produced it |
| Never read the baseline from the checked-out tree of a pull request | The author controls that file |
| Download it in a step the pull request cannot change, with a token limited to reading artifacts | The download step is part of the trust boundary |

A baseline applies only to the same repository and target. CRAB compares the report's `repository` URL and `target` (the scanned directory's name) with the baseline's. `ci` takes the repository URL from the CI platform: `GITHUB_SERVER_URL` and `GITHUB_REPOSITORY`, `CI_PROJECT_URL`, `BUILD_REPOSITORY_URI` or Jenkins `GIT_URL`; `scan` takes it only from `--repository`. If the scan has no repository URL, or either value differs, no finding counts as unchanged and no missing finding as fixed: every finding stays new and missing ones are `unverified`. Pass the same `--repository` URL when producing the baseline and the scan, whether with `scan` or with `ci` where the platform provides no URL. A monorepo needs one baseline per scan root: CRAB records only the directory name, not its path in the checkout.

If a new-only gate or server triage relies on credential identity, inject the project’s `CRAB_CREDENTIAL_KEY` into the **scanner process** from a trusted secret store. For containerized scans it must be available inside the container; setting it only on a host runner is not sufficient. Do not expose it to untrusted pipelines. Missing or rotated keys invalidate credential comparisons; see [credential identity](integrations.md#credential-identity).

### Comparing image versions offline

Generate a trusted baseline with `scan --repository https://git.example/team/app --image-archive baseline.tar --engines trivy-image`. Then use the same repository and scan-root name, `ci --image-archive candidate.tar --engines trivy-image --new-since BASE_REPORT.json` (or `scan` with the same repository). No image is pulled. A single verified archive on each side must share the selected Linux platform and the same immutable identity or a single unambiguous normalized repository name from archive tags/matched references. Tags are operator-supplied lineage metadata, not signatures; protect the baseline and exports. Multi-image, unnamed changed-digest or different-platform comparisons remain unverified. For a multi-platform export, pass a single `--image-platform OS/ARCH[/VARIANT]` to both the baseline and the candidate scan, and run one comparison per platform: with `--image-platform all` or several platforms, the report has more than one image row and the comparison is unverified.

Image configuration uses the same native rule and scanner version. Package comparison requires complete live offline archive Trivy imports, identical engine versions and identical SHA-256 of the advisory and optional Java database before and after the scan. A missing or changing database identity is unverified. Keep the offline cache protected and unchanged during scanning. Rebuilds preserve comparison identity for the same advisory and exact package ecosystem/name/version/PURL; an upgraded but still vulnerable version is new, not silently grandfathered. Existing digest-scoped fingerprints and exceptions do not change. Missing findings become fixed only with comparable evidence; disabled rules do not prove a fix. Reports record both image digests/platforms and separate comparison coverage. A new-only gate exits 2 (`image_baseline_unverified`) if either image scope is not comparable, even if the candidate is clean. Ordinary source-only comparisons are unchanged.

## Standalone and connected modes

Standalone mode is the default. The scan opens no connection of its own and engines run with their offline flags. Everything the job publishes goes through the CI system: the SARIF upload, artifacts, the job summary and annotations. Each template lists these channels and the switches that disable them in the [network policy guide](network.md#ci-templates). A [network policy](network.md) restricts or refuses CRAB's own connections. [Network communication and data handling](data-handling.md) lists what each mode sends, which credential it uses and what stays on disk.

Connected mode sends `POST /api/v1/projects/{key}/scans` to the server with the report, the checkout or single-image SBOM when generated (per-image SBOM files are not uploaded), `source: runner` and the platform and run URL. See the [API reference](api.md).

| Rule | Behaviour |
|---|---|
| Token | `--token` or `CRAB_TOKEN`, sent only as `Authorization: Bearer`. Never printed or recorded. |
| Redirects | Not followed, so the token cannot be forwarded to another location |
| Plain HTTP | Refused unless the host is `localhost`, `127.0.0.1` or `::1`, because the token would cross the network unencrypted. Both CI and workers treat `*.localhost` names as remote and bypass proxies for plain HTTP loopback requests. Under a network policy, only numeric loopback addresses listed in the policy. |
| Network policy | Checked before connecting. A refused upload has `reason: network_policy` and is handled like any failed upload. |
| Size | The report and SBOM are limited to 32 MiB each, matching the server. Per-image inventories are part of the report, so a report with many large `image_inventories` can exceed the limit and fail the upload. |
| Failure | A warning on stderr and in the platform's warning channel. `--require-upload` turns it into exit 2. |
| Scan metadata | `X-Crab-Scanned-At` (the run's start time, `YYYY-MM-DDTHH:MM:SSZ`), `X-Crab-Upload-Id` (a random UUID per run, recorded as `upload_id` in `crab-run.json`) and `X-Crab-Scan-Root` (the scanned directory below the CI workspace, `""` or ending in `/`, percent-encoded as UTF-8 so spaces and non-ASCII names arrive intact). The JSON body is unchanged, so servers that do not know the headers ignore them. |
| Record | `crab-run.json` `upload`: `status`, `http_status`, `scan_id`, `url`, `reason` and the server's `detail`, with the token replaced by `[redacted]` |

Create a project token with the `scan:upload` scope in the WebUI project settings and store it as a CI secret.

## Scanner image

`deployments/docker/scanner.Dockerfile` builds `ghcr.io/jarhu/crab-risk-scan`. The release workflow publishes it for `linux/amd64` and `linux/arm64` with build provenance and an SBOM.

| Property | Value |
|---|---|
| Base | `python:3.13-slim`, pinned by digest. Dockerfile frontend `docker/dockerfile:1.7`, pinned by digest. |
| Python dependencies | Hash-locked in `deployments/docker/requirements-scanner.txt`, installed with `pip install --require-hashes --no-deps`. CRAB itself is installed with `--no-deps --no-build-isolation`. |
| Engines | `crab-risk-scan engines install --dest /opt/crab/engines`, checksum-verified. `CRAB_ENGINE_DIR=/opt/crab/engines/bin`. No engine discovery policy; [derived images](integrations.md#engine-discovery-policy) can bake one. |
| Databases | `CRAB_CACHE_DIR=/opt/crab/cache`, owned by uid 10001, mode 0755. Other uids can read but not write it. |
| User | `crab`, uid and gid 10001. Runs under any uid; other uids need their own cache directory. |
| Build context | Only `pyproject.toml`, `LICENSE`, `README.md`, `crab_risk_scan/` and the requirement file are copied. `.dockerignore` also excludes `.env` files, `scan/` and `.crab-cache`. |
| Entrypoint | `crab-risk-scan`, working directory `/work` |

| Build argument | Default | Effect |
|---|---|---|
| `INSTALL_PWSH` | `false` | Install PowerShell 7.6 LTS (checksum-pinned) so the PSScriptAnalyzer engine runs. The published image sets it to `true`. |
| `PREFETCH_DB` | `false` | Run `db update` during the build. Release builds set this to `true` so the databases are usable with `--network none` and no cache mount. |
| `PYTHON_IMAGE` | pinned digest | Alternative base image |

```sh
docker build -f deployments/docker/scanner.Dockerfile --build-arg INSTALL_PWSH=true -t crab-risk-scan .
mkdir -p "$HOME/crab-results" "$HOME/crab-cache"
docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges --user "$(id -u):$(id -g)" -e HOME=/tmp \
  -v "$PWD:/work:ro" -v "$HOME/crab-results:/out" -v "$HOME/crab-cache:/cache" \
  crab-risk-scan ci . --output-dir /out --cache-dir /cache
```

The CI templates run the container under the host uid so results stay writable. They therefore mount their own cache directory. For GitHub Actions and Azure, restore a trusted cache or enable `update-db`/`updateDb` on a connected run. For Jenkins, populate the mounted cache separately before starting the offline job. An applicable installed engine without its database makes the scan incomplete (exit 2), even in `auto`. A database prefetched into the image (`PREFETCH_DB=true`) is used only when the container runs as uid 10001, for example in the GitLab template.

### Hash-locked image requirements

The server image uses `deployments/docker/requirements-server.txt` (server, DOCX and PostgreSQL extras), the scanner image `requirements-scanner.txt` (DOCX, templates, Compose, remediation, analysis and image-trust extras). Both include `setuptools` from `deployments/docker/build-requirements.in`, which must equal the `[build-system]` pin in `pyproject.toml`. The files are universal: one set of hashes covers `linux/amd64` and `linux/arm64`. Regenerate them after any dependency change, with `uv` installed in a throwaway virtual environment outside the repository:

```sh
python -m venv /tmp/uv-venv && /tmp/uv-venv/bin/pip install uv
for spec in "scanner --extra docx --extra compose --extra templates --extra remediation --extra analysis --extra image-trust" "server --extra server --extra docx --extra postgres"; do
  set -- $spec; name=$1; shift
  /tmp/uv-venv/bin/uv pip compile pyproject.toml deployments/docker/build-requirements.in "$@" \
    --universal --python-version 3.13 --generate-hashes \
    --custom-compile-command "see docs/ci.md (Hash-locked image requirements)" \
    -o "deployments/docker/requirements-$name.txt"
done
rm -rf /tmp/uv-venv
```

### Pinned image inputs

| Input | Where |
|---|---|
| `python:3.13-slim`, `node:24-slim`, `docker/dockerfile:1.7` | `PYTHON_IMAGE`, `NODE_IMAGE` and `# syntax=` in both Dockerfiles |
| `postgres:17-alpine` | `compose.yaml` |
| `tonistiigi/binfmt`, `moby/buildkit` | `setup-qemu-action` `image` and `setup-buildx-action` `driver-opts` in `release.yml` |

All are pinned to the multi-arch index digest. To update one, read the digest from the registry, for example `docker buildx imagetools inspect node:24-slim`, and replace tag and digest together. The server image’s Node build stage uses this digest pin; the WebUI jobs outside Docker in `test.yml` and `release.yml` use `node-version: lts/*`, not the same pinned runtime. `tests/test_delivery.py` checks the image pins.

### Verifying a release

From the first release published after 11 December 2026, the GitHub Release `v<VERSION>` carries the qualified wheel and sdist, `SHA256SUMS` for both, and `crab-risk-scan-<VERSION>-release.json`. The manifest names the repository, tag, source commit, release workflow and run, the SHA-256 of both distributions, and the multi-architecture index digest of the scanner and server images with their `linux/amd64` and `linux/arm64` platform digests. The release workflow attests the wheel, sdist, `SHA256SUMS`, manifest and both image indexes with [GitHub artifact attestations](https://docs.github.com/actions/security-for-github-actions/using-artifact-attestations) (SLSA provenance signed through Sigstore), checks the uploaded assets before it publishes the release, and then verifies every asset downloaded without credentials. Releases 0.3.0 to 0.3.2 have no such assets, and their image release tags were never promoted.

Take the identity from the tag, never from a downloaded file. Stop if the tag lookup prints `STOP`: without the commit the later checks would not pin it. The commands use GitHub CLI options available in version 2.89. `sort | tail` selects the commit of an annotated tag (the `^{}` line) or the single line of a lightweight tag.

```bash
VERSION=X.Y.Z
REPO=jarhu/crab-risk-scan
COMMIT="$(git ls-remote "https://github.com/$REPO" "refs/tags/v$VERSION" "refs/tags/v$VERSION^{}" | sort -k2 | tail -n 1 | cut -f1)"
[[ "$COMMIT" =~ ^[0-9a-f]{40}$ ]] || echo "STOP: tag v$VERSION not found"
identity=(--repo "$REPO" --cert-identity "https://github.com/$REPO/.github/workflows/release.yml@refs/tags/v$VERSION"
          --source-ref "refs/tags/v$VERSION" --source-digest "$COMMIT" --signer-digest "$COMMIT" --deny-self-hosted-runners)
mkdir "crab-$VERSION" && cd "crab-$VERSION"
gh release download "v$VERSION" --repo "$REPO" --pattern SHA256SUMS --pattern "crab-risk-scan-$VERSION-release.json"
gh attestation verify SHA256SUMS "${identity[@]}"
gh attestation verify "crab-risk-scan-$VERSION-release.json" "${identity[@]}"
```

Each command must exit 0. `gh attestation verify` rejects a file whose bytes differ from the attested ones, and an attestation from another repository, workflow, tag or commit. Do not drop an identity option to make a check pass.

**PyPI.** Download the wheel without dependencies, check that it is the only file, then verify and install that file:

```bash
python3 -m pip download "crab-risk-scan==$VERSION" --no-deps --only-binary=:all: --dest pypi
ls pypi
gh attestation verify "pypi/crab_risk_scan-$VERSION-py3-none-any.whl" "${identity[@]}"
(cd pypi && grep "  crab_risk_scan-$VERSION-py3-none-any.whl\$" ../SHA256SUMS | sha256sum --check --strict)
python3 -m pip install --no-index --no-deps "pypi/crab_risk_scan-$VERSION-py3-none-any.whl"
```

`ls` must list only `crab_risk_scan-<VERSION>-py3-none-any.whl`. On macOS use `shasum -a 256 --check` instead of `sha256sum --check --strict`. Verify the sdist, `crab_risk_scan-<VERSION>.tar.gz`, from PyPI or the GitHub Release the same way. The core needs no dependencies. The provenance does not cover the dependencies of the `server` and `docx` extras: install those from your own reviewed, hash-locked requirements. PyPI also stores its own [PEP 740](https://peps.python.org/pep-0740/) attestation for each file, made by the `pypi` environment of the same workflow: `pypi-attestations verify pypi --repository https://github.com/jarhu/crab-risk-scan "pypi:crab_risk_scan-$VERSION-py3-none-any.whl"` checks it, but not the commit.

**Containers.** Read the index digest from the verified manifest, verify it, compare it with the release tag and use only the digest:

```bash
for role in scanner server; do
  ref="$(python3 -c 'import json, sys; i = json.load(open(sys.argv[1]))["images"][sys.argv[2]]; print(i["repository"] + "@" + i["digest"])' "crab-risk-scan-$VERSION-release.json" "$role")"
  gh attestation verify "oci://$ref" "${identity[@]}"
  test "$(docker buildx imagetools inspect "${ref%@*}:$VERSION" --format '{{json .Manifest.Digest}}')" = "\"${ref#*@}\"" && echo "$ref"
done
```

Use the printed reference, for example `ghcr.io/jarhu/crab-risk-scan@sha256:...`, as `image-tag` `VERSION@sha256:...` (GitHub Actions), `image` (Azure), `CRAB_IMAGE` (GitLab, Jenkins) or in the pre-commit `entry`. Pulling by tag can return a different image later. The BuildKit provenance and SBOM stored beside each image are unsigned build metadata, not verification.

For a host without network access, save the bundles and trust root on a connected machine with `gh attestation download FILE_OR_oci://REF --repo "$REPO"` and `gh attestation trusted-root > trusted_root.jsonl`, then add `--bundle <downloaded>.jsonl --custom-trusted-root trusted_root.jsonl` to the same `gh attestation verify` commands. A trust root expires: refresh it before each import.

### Release settings

For the first offline release’s qualification history, see the [0.3.0 decision and findings ledger](release-0.3.0.md). Use the following process for a new release. A successful PR smoke, a matching version or a tag alone is not approval.

| Setting | Value |
|---|---|
| Environment `pypi` | Required reviewers. Deployment tag rule `v*`. |
| Environment `release` | Required reviewers. Deployment tag rule `v*`. Gates staging both images by digest, their promotion to release tags and the `evidence` job, which publishes the GitHub Release. |
| Tag ruleset | Restrict creation, update and deletion of `v*` tags to maintainers |
| Immutable releases | Recommended. Once the `evidence` job publishes the release, GitHub refuses to change its assets or move its tag. |
| PyPI | Trusted publisher for this repository, workflow `release.yml`, environment `pypi` |

1. Rehearse without publishing. Run **Release** via `workflow_dispatch` on the proposed commit's branch, or push a `release/**` branch. It runs the upstream suite, builds the wheel **from the sdist** after compiling the WebUI, installs the wheel without an index, and builds and smokes the scanner and server on native Linux amd64 and arm64. The release scanner includes PowerShell and prefetched databases. `pip check` must pass in the installed application and pip-engine environments; a valid download hash does not prove that dependencies are compatible.
2. Before tagging, run `python tests/deployment/release_controls.py jarhu/crab-risk-scan` with a GitHub CLI login. It checks for actual required reviewers, a single `v*` **tag** deployment policy on each environment, and enforced creation, update and deletion rules covering `refs/tags/v*` (or all tags) without exclusions. A maintainer must separately review who can bypass those rules and confirm the exact owner, project, workflow and environment in the PyPI trusted-publisher settings. A public PyPI lookup cannot verify a pending publisher. Do not tag if any check is missing.
3. Record the reviewed full SHA, passing run/attempt URLs, evidence files, and any explicitly accepted residual finding with its owner and rationale. On the approved commit on `main`, push the tag `v<VERSION>` (`git tag v<VERSION> <SHA>` and `git push origin v<VERSION>`), where `VERSION` exactly matches `crab_risk_scan.__version__`. Do not create the GitHub Release by hand: the `evidence` job creates it as a draft and publishes it only after verification, and a release published earlier can no longer receive assets once immutable releases are on. Use a new version, not an already published tag. In the tag run the suite and the distribution build start at once. `attest-dist` attests the built wheel and sdist before `pypi` may run. After the build and the tag checks, `stage` requests the `release` environment and pushes each multi-architecture index once, by digest and without tags; the native amd64 and arm64 deployment jobs then qualify those staged indexes. `pypi` and the promotion job `images` wait for the build, the suite, that qualification, the `public` check and their environment approvals. Approve only that SHA and run. Do not use a fork tag, a PyPI API token or a manual registry upload as a substitute.
4. After `stage` creates `ghcr.io/jarhu/crab-risk-scan` and `ghcr.io/jarhu/crab-risk-scan-server`, make both packages public. The `public` job resolves both staged indexes without credentials; if it fails, change the visibility and re-run the failed jobs. After publication the tag run fetches the wheel and sdist from PyPI, waiting up to about nine minutes for the PyPI JSON API to list both files after the upload, compares their SHA-256s with the built files and installs the downloaded wheel in a fresh offline environment. On both architectures it pulls the scanner and server using the **index digests returned by the pushes** and repeats the network-isolated scan and the SQLite/PostgreSQL deployment checks without rebuilding. Each platform image carries the databases fetched during its own build: record `database-sha256.json` for both architectures. The `evidence` job then requests the `release` environment again: approve it for the same run. It checks that the tag still names the run's commit and assembles `SHA256SUMS` and the release manifest from the qualified files and the newest passing `published-evidence-*` of each architecture. It verifies the attestations of the wheel, sdist and both image indexes against the tag, commit and workflow, and requires the same `gh attestation verify` options to reject a changed wheel, another commit and another tag. It checks that each image release tag resolves to the qualified index without credentials and attests `SHA256SUMS` and the manifest. It uploads only missing assets to the draft release, publishes it and requires the public assets, downloaded without credentials, to match the files it attested. These assets are what users check in [verifying a release](#verifying-a-release). Download `built-dist-evidence`, `offline-deployment-*`, `published-evidence-*` and `release-evidence-*` and archive them with the release decision: the qualification records are not release assets, and Actions artifacts expire. A partial upload or failed post-publication check is **not** a qualified release: retain the evidence and do not move the tag or replace published bytes. Before retrying, the workflow verifies the hashes of all existing PyPI files. Container tag promotion waits for verification of the complete public distribution. Re-run the failed jobs of the same run, never a new build: `pypi` uploads only the files PyPI does not have yet, and `verify-published` requires every published file and image to match the built artifacts.

Recovery never deletes or replaces a published file, image tag or release asset. A release is verified only when the `evidence` job has passed. GitHub allows re-runs of a workflow run for 30 days, and recovery also needs the run's artifacts, which the repository's retention period removes. After either limit, or when a re-run cannot help, leave the release unverified, say so in its notes and publish a new version.

| State after a failure | Published so far | Recovery |
|---|---|---|
| `attest-dist`, `public` or an earlier job failed | Nothing; staged images are untagged | Re-run the failed jobs. |
| `pypi` failed during or after upload | Some or all PyPI files | Re-run the failed jobs. The preflight verifies the hashes of existing files and the upload adds only missing ones. |
| `images` or `verify-published` failed | PyPI files, perhaps some image tags | Re-run the failed jobs. Promotion re-tags only the qualified index digests. |
| `evidence` failed before uploading | PyPI files and image tags; no verified release | Re-run the failed jobs. A re-run attests identical bytes again, which adds an attestation but changes no subject. |
| An asset upload was interrupted | An incomplete asset in the draft release | Re-run the failed jobs. Only an incomplete asset of a draft is deleted and uploaded again. |
| A release asset differs from the qualified file, the release has an unexpected asset, or the tag names another commit | Unknown | Stop. Do not delete or replace anything. Investigate who changed it, yank the affected PyPI version if needed and publish a new version. |
| The release workflow or `release_evidence.py` at the tag is defective | As above | A re-run uses the tagged files, so it cannot help. Fix `main` and publish a new version. |

## Repository security checks

[`.github/workflows/scorecard.yml`](../.github/workflows/scorecard.yml) runs [OpenSSF Scorecard](https://github.com/ossf/scorecard) every Monday at 05:17 UTC. A maintainer can also run **Scorecard** from the Actions tab on the default branch. A dispatch on another branch or tag skips every job, and pull requests never run the workflow.

| Job | Token permissions | Purpose |
|---|---|---|
| `analysis` | `id-token: write` | Runs the only Scorecard scan and signs the result for publication. The Scorecard API receives this job's `GITHUB_TOKEN` with the result, so the job holds no other scope. |
| `verify` | `contents: read` | Checks out the repository without credentials and runs `tests/deployment/scorecard_commit.py`, which confirms that the scan analyzed the workflow commit |
| `code-scanning` | `security-events: write` | Uploads the same scan's SARIF to code scanning under the verified commit, and only after `verify` confirmed it |
| `summary` | `contents: read` | Checks out the repository without credentials and runs `tests/deployment/scorecard_summary.py` |

The workflow grants no default permissions, blocks cache access with `cache-mode: none` and uses no secrets or personal access tokens. Every action is pinned to a full commit SHA. The pinned `ossf/scorecard-action` starts the `ghcr.io/ossf/scorecard-action` image by version tag, so review a new Scorecard release before pinning its commit.

The Scorecard API accepts published results only if `analysis` is the only job that runs Scorecard and the only job with `id-token: write`. That job must run on an Ubuntu runner, use only Scorecard's approved actions and have no `run` steps, `env`, `defaults`, containers or services. `tests/test_delivery.py` checks these rules.

### Where results appear

| Result | Location | Visibility |
|---|---|---|
| Aggregate and per-check scores | Job summary of **Scorecard checks**: scanned commit, Scorecard version, publication status, and each check's score and reason | Anyone who can view the run |
| Raw results | Artifact `scorecard-results` (`results.sarif`, `results.json`), kept for 90 days | Signed-in users with read access |
| Alerts | Code scanning, tool **Scorecard**: one alert per check below Scorecard's threshold, uploaded only when the analyzed commit is verified | Users with write access |
| Public result | api.scorecard.dev and the [Scorecard viewer](https://scorecard.dev/viewer/?uri=github.com/jarhu/crab-risk-scan) | Everyone. Only `jarhu/crab-risk-scan` publishes. |

Each result is produced independently. If the Scorecard API rejects publication, the `analysis` job fails (`fail_on_publish_error`). Network errors and HTTP 408, 429 or 5xx responses produce only a warning, so the viewer can show an older result. The job summary shows whether the result was published and the HTTP status; if publication failed, use the artifact. Scorecard writes `results.json` only when it publishes, so the summary of a fork's run has no scores and the run uploads no alerts.

Scorecard scans the head of the default branch when the `analysis` job starts, which can differ from the workflow commit if a push lands after the run was triggered. Code scanning files an upload under the commit it is given, so the SARIF is uploaded only for the commit Scorecard analyzed. The SARIF itself records no repository commit; its `automationDetails.id` holds the commit of the Scorecard tool. The `verify` job therefore reads `repo.commit` from the `results.json` of the same scan:

| Analyzed commit | `verify` | `code-scanning` |
|---|---|---|
| Equals the workflow commit | Succeeds | Uploads the SARIF with that commit as `sha` |
| Differs from the workflow commit | Fails with both commits in its annotation | Skipped. The summary also warns. Run Scorecard again. |
| Unknown: publication was skipped, so there is no `results.json` | Succeeds with a warning | Skipped. The SARIF stays in the artifact. |
| Unknown: `results.json` is missing after an attempted publication, or unreadable | Fails | Skipped |

### Interpreting results

| Score | Meaning |
|---|---|
| 0–10 | The check ran. 0 can be legitimate, for example CII-Best-Practices without a badge. |
| `?` (−1) | Inconclusive, for example Signed-Releases when the repository has no GitHub releases. Scorecard excludes it from the weighted aggregate and creates no alert. |
| Not listed | Scorecard did not run the check. Webhooks is experimental and omitted by default. |

Branch-Protection reads repository rulesets with the default token. Some classic branch protection settings require administrator access and can be missing from the result. `tests/deployment/release_controls.py` checks only the release environments and `v*` tag rules, not branch protection.

A low score does not fail the workflow; only a failed scan, upload or publication, or a scan of a commit other than the workflow commit, does. Treat each check below 10 as a follow-up, an accepted exception or a false positive.

### Validating publication

A fork run cannot publish, so it cannot show that the Scorecard API accepts this workflow. After the workflow first reaches the default branch of `jarhu/crab-risk-scan`, run **Scorecard** from the Actions tab and confirm:

1. The **Scorecard checks** summary shows `Published to api.scorecard.dev: yes (status: 201)` and the merge commit as the scanned commit.
2. **Verify the analyzed commit** and **Upload Scorecard alerts** succeeded, and code scanning lists the **Scorecard** tool for that commit.
3. The [Scorecard viewer](https://scorecard.dev/viewer/?uri=github.com/jarhu/crab-risk-scan) shows the result for that commit.

If the API rejects publication, the `analysis` job fails and its annotation contains the API's reason.

### Accepted exceptions

Record every accepted check below 10 in this table. Scorecard creates no alert for inconclusive checks or for checks that meet their threshold, so the record must be complete on its own. If an alert exists, dismiss it in code scanning as "Won't fix" and link the record. Report a suspected vulnerability in CRAB privately as described in [SECURITY.md](../SECURITY.md) before you open a public follow-up.

No exceptions have been accepted yet.

| Check | Score when accepted | Rationale | Owner | Issue | Review by |
|---|---|---|---|---|---|

## GitHub Actions

`integrations/github-actions/action.yml` runs the scanner image, uploads SARIF to code scanning, uploads the results folder and then enforces the policy. The scan step runs with `--network none` unless `server-url` is set.

```yaml
permissions:
  contents: read
  security-events: write
jobs:
  crab:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false
      - uses: actions/cache@v6
        with:
          path: ${{ runner.temp }}/crab-cache
          key: crab-db-${{ github.run_id }}
          restore-keys: crab-db-
      - uses: jarhu/crab-risk-scan/integrations/github-actions@v0.3.2
        with:
          policy: .crab/policy.json
          exceptions: .crab/exceptions.json
          sbom: "true"
          cache-dir: crab-cache
          update-db: "true"
          server-url: https://crab.example.com
          project: demo-service
          token: ${{ secrets.CRAB_TOKEN }}
          credential-key: ${{ secrets.CRAB_CREDENTIAL_KEY }}
```

| Input | Default | Purpose |
|---|---|---|
| `path` | `.` | Directory to scan |
| `engines`, `fail-on`, `policy`, `exceptions`, `new-since`, `sbom` | scan defaults | Passed to `ci` |
| `annotations` | 50 | Annotation limit |
| `no-fail` | `false` | Pass the job when the policy fails |
| `output-dir` | a new private folder under `$RUNNER_TEMP` | Results folder. A chosen folder must be new or empty and must not pass through a symbolic link that is really below the workspace or `$RUNNER_TEMP`, including one reached through a link from elsewhere. `args` cannot override it. |
| `cache-dir`, `update-db` | none, `false` | Database cache outside the workspace. Relative paths resolve against `$RUNNER_TEMP`. |
| `upload-sarif`, `sarif-category` | `true`, `crab-risk-scan` | Code scanning upload. Needs `security-events: write`. |
| `artifact-name` | `crab-results` | Workflow artifact. Empty disables it. |
| `server-url`, `project`, `token`, `require-upload` | none | Connected mode |
| `credential-key` | none | `CRAB_CREDENTIAL_KEY` for the scan. Pass it from a secret. When set, it is passed to the scanner container by name, in standalone and connected mode. |
| `image`, `image-tag` | `ghcr.io/jarhu/crab-risk-scan`, `0.3.2` (the release version) | Scanner image. `image-tag` accepts `TAG` or `TAG@sha256:DIGEST`. |
| `args` | none | Extra `ci` arguments, split on spaces |
| `network-policy` | none | Absolute path of a [network policy](network.md) on the runner, outside the workspace. It is mounted read-only as the system policy for the database update and the scan. |

`persist-credentials: false` keeps the checkout token out of `.git/config`, where the scanned tree and its engines could read it. When you pin the action by commit SHA, the image tag still defaults to the release version of that commit, never `latest`. Pin `image-tag` with a digest for immutable runs.

The container gets the workspace read-only. Only the results folder, the cache directory and the `GITHUB_OUTPUT` and `GITHUB_STEP_SUMMARY` files are writable, and it runs with `--cap-drop ALL` and `no-new-privileges`. Policy, exception and baseline paths must be inside the workspace. Code scanning resolves SARIF locations against the repository root, so scan the repository root when you rely on code scanning alerts. Annotations handle subdirectories.

To create no SARIF upload and no workflow artifact, so that only the job summary, the step outputs and the job log remain, see [GitHub Actions without SARIF or artifacts](data-handling.md#github-actions-without-sarif-or-artifacts).

## GitLab CI

Include `integrations/gitlab-ci/crab.gitlab-ci.yml` and override its variables.

```yaml
include:
  - remote: https://raw.githubusercontent.com/jarhu/crab-risk-scan/v0.3.2/integrations/gitlab-ci/crab.gitlab-ci.yml
variables:
  CRAB_POLICY: .crab/policy.json
  CRAB_EXCEPTIONS: .crab/exceptions.json
  CRAB_UPDATE_DB: "true"
```

| Job | Behaviour |
|---|---|
| `crab-scan` | Runs `ci --no-fail` in a fresh output directory. A complete scan publishes Code Quality, SARIF and the results folder even when policy fails. An operational error stops the job with the scanner’s exit status. A missing gate report returns 2. |
| `crab-gate` | Runs `crab-risk-scan gate crab-results/report.json` with the same policy and exceptions. Fails the pipeline on exit 1 or 2. |

| Tier | Result |
|---|---|
| Free and Premium | The Code Quality report appears in merge request widgets and the pipeline. The SARIF report is stored as a job artifact only. |
| Ultimate | The SARIF report also feeds the Security tab, the vulnerability report and security policies (GitLab 18.11 and later). GitLab ingests SARIF only from a job that succeeds, which is why the scan and the gate are separate jobs. |

Reserve `CRAB_RESULTS` (default `crab-results`) for generated artifacts in the job checkout. Each scan discards previous contents before preparing the cache or running the scanner. Use a relative directory with ordinary parent directories.

Set `CRAB_TOKEN` as a masked CI/CD variable and `CRAB_SERVER_URL` and `CRAB_PROJECT` for connected mode. Set `CRAB_CREDENTIAL_KEY` as a masked CI/CD variable too. The jobs run in the scanner image, so the scan reads CI/CD variables from its environment in both modes. The scanner image runs as uid 10001. The GitLab Docker executor's default umask makes the checkout writable for it.

On a cache miss, the GitLab job seeds its writable cache from the scanner image’s prepared databases in `/opt/crab/cache` when present. Build or supply a prefetched image for offline use.

The cache key includes `CI_COMMIT_REF_PROTECTED`. Only branch pipelines on protected branches push the cache (`policy: pull-push`); merge request, unprotected and tag pipelines only pull. Unprotected refs do not read the protected key, and the template never pushes the unprotected key. On unprotected refs, plan for a cold cache every time. Use a prefetched scanner image or set `CRAB_UPDATE_DB=true` on a connected runner. On a missing or empty cache the scan copies `/opt/crab/cache` from the image if present; without a prepared image or cache, fetch the databases before relying on an offline result. `crab-scan` refuses to run when `CRAB_CACHE_DIR` is a symlink, is tracked by git or is not a directory, because the scanned repository would then supply the vulnerability databases.

## Azure Pipelines

`integrations/azure-devops/crab-scan.yml` is a steps template for Linux agents with Docker.

```yaml
resources:
  repositories:
    - repository: crab
      type: github
      name: jarhu/crab-risk-scan
      ref: refs/tags/v0.3.2
      endpoint: github-connection
steps:
  - checkout: self
  - task: Cache@2
    inputs:
      key: crab-db | "$(Agent.OS)"
      path: $(Pipeline.Workspace)/crab-cache
  - template: integrations/azure-devops/crab-scan.yml@crab
    parameters:
      policy: .crab/policy.json
      cacheDir: crab-cache
      updateDb: true
```

The scan step publishes `report.sarif` as the `CodeAnalysisLogs` build artifact, which the SARIF SAST Scans Tab extension displays, and the full folder as the `crab-results` pipeline artifact. The results folder in `$(Agent.TempDirectory)` must be new or empty and must not be a link; the SARIF copy is made only from a regular file. The gate step runs `crab-risk-scan gate`. Set `gate: false` to skip it. Relative `cacheDir` paths resolve against `$(Pipeline.Workspace)`; without `cacheDir` the step uses an empty cache in `$(Agent.TempDirectory)`. The sources are mounted read-only; only the results folder and the cache are writable. For connected mode, set `serverUrl` and `project` and define the secret variable named by `tokenVariable` (default `CRAB_TOKEN`). Define the secret variable named by `credentialKeyVariable` (default `CRAB_CREDENTIAL_KEY`) for the credential key; when it is defined, the scan step passes it to the scanner container in both modes. `networkPolicy` takes the absolute path of a [network policy](network.md) on the agent, outside the sources directory. It is mounted read-only as the system policy for the database update and the scan.

## Jenkins

`integrations/jenkins/Jenkinsfile` needs the Docker Pipeline plugin and a Linux agent with Docker. The scan stage removes any stale results folder, runs `ci --no-fail`, archives the folder and records the SARIF findings with the Warnings Next Generation plugin. It fails when `ci` exits 2, which means incomplete coverage or an artifact that was refused or not written, even if `report.json` exists. Set `CRAB_RESULTS` (default `crab-results`) to a relative directory in the workspace with ordinary parent directories. Before it removes anything, the scan stage fails with exit 2 when `CRAB_RESULTS` is empty or absolute, contains a `.`, `..` or `.git` component, contains `//` or ends with `/`, or has a parent directory that is a symbolic link. It does not follow that link: it moves the link out of the workspace, so the archive step cannot read through it. A `CRAB_RESULTS` that is itself a link is removed; its target is kept. The gate stage runs `crab-risk-scan gate`. The console shows the runner summary. An empty `CRAB_CACHE_DIR` uses `$WORKSPACE_TMP/crab-cache`. For connected mode, set `CRAB_SERVER_URL` and `CRAB_PROJECT` and store the token as a Secret text credential named by `CRAB_TOKEN_CREDENTIAL`. For credential exceptions, store the project's `CRAB_CREDENTIAL_KEY` as a Secret text credential and set `CRAB_CREDENTIAL_KEY_CREDENTIAL` to its ID; the scan stage binds it in standalone and connected mode. The default, empty, scans without a key. The gate stage does not need the key.

## pre-commit

`.pre-commit-hooks.yaml` provides two hooks. Both scan the whole working tree and print the Markdown report.

| Hook | Runs |
|---|---|
| `crab-risk-scan` | The Python package with the engines installed on the developer machine |
| `crab-risk-scan-docker` | The scanner image with its pinned engines |

```yaml
repos:
  - repo: https://github.com/jarhu/crab-risk-scan
    rev: v0.3.2
    hooks:
      - id: crab-risk-scan-docker
        args: [., --fail-on, high]
```

## Offline databases in CI

Install the checksum-pinned engines and fetch the Trivy and OSV-Scanner databases during connected preparation. Scans read the databases locally; `db update` refreshes them. Choose one approach:

| Approach | How |
|---|---|
| Prefetched image | Build with `PREFETCH_DB=true` and rebuild on a schedule. Scans need no cache and no network. |
| CI cache | Restore a cache directory, run `db update` into it with network access, then scan offline with `--cache-dir`. The templates do this with `update-db`, `CRAB_UPDATE_DB` and `updateDb`. |
| Air-gapped | Run `db update` on a connected host, copy the cache directory into the CI environment and pass `--cache-dir` or set `CRAB_CACHE_DIR` |

The cache must be outside the scanned directory. CRAB refuses a cache inside the target, because the target would control the vulnerability databases. GitLab caches only paths inside the checkout, so its template moves `.crab-cache` to `/tmp/crab-cache` for the scan and back afterwards, after checking that the folder is neither tracked nor a symlink. Keep GitLab's default of separate caches for protected and unprotected branches.

The results folder is written after the scan. In persistent workspaces, delete an old results folder before scanning or keep it outside the target.

[Architecture](architecture.md) · [Reports](reporting.md) · [Scanner integrations](integrations.md) · [Roadmap](roadmap.md) · [GitHub workflow commands](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands) · [Azure logging commands](https://learn.microsoft.com/en-us/azure/devops/pipelines/scripts/logging-commands) · [GitLab SARIF reports](https://docs.gitlab.com/user/application_security/detect/sarif/) · [GitLab Code Quality](https://docs.gitlab.com/ci/testing/code_quality.html)
