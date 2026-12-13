# Security assessment for enterprise deployments

This assessment helps a security reviewer decide whether and how an organization can run CRAB. It compares five ways to deploy CRAB, explains why CRAB starts processes, runs PowerShell, writes files and opens connections, shows how to verify who published a build, separates released controls from merged and proposed ones, and ends with a checklist to repeat against the build you intend to run. It assesses CRAB itself: not the repositories it scans, the code of the third-party engines, your CI platform or a model provider. Rows stay short and link to the page that owns the details. The [deployment and operations guide](guides/system-owners.md) from [#48][i48] is the operational companion.

> **Assessed revision.** This assessment describes commit [`7d3615bb7b03f9738190ab705cce4f9b5d87ac28`](https://github.com/jarhu/crab-risk-scan/commit/7d3615bb7b03f9738190ab705cce4f9b5d87ac28) on `main` (CRAB 0.3.2 plus unreleased changes), as of 12 December 2026. The latest release was [v0.3.2](https://github.com/jarhu/crab-risk-scan/releases/tag/v0.3.2), tag commit [`37e37cdffc07a6a47713e47c20142484d6b36c04`](https://github.com/jarhu/crab-risk-scan/commit/37e37cdffc07a6a47713e47c20142484d6b36c04). The [Test workflow][run-test] passed on the assessed commit: unit tests on Linux, Windows and macOS, live engines, PostgreSQL, the WebUI and the installed wheel. Test links point to the assessed tree. For this assessment, CRAB was installed from that commit. On Windows 11 with Python 3.13.13, PowerShell 7.7.1 and Docker Compose 5.8.1, [checklist](#review-checklist) steps 1, 3, 4, 6, 7 and 8 ran as written, step 2 ran 1,396 tests, this page's own test included, with 145 skipped and 4 errors from the symbolic link privilege that step 2 describes, and step 11 ran up to `docker compose config`. Steps 3, 4 and 9 also ran on Linux (WSL 2, Python 3.13.9), and step 3 with the v0.3.2 wheel from PyPI. Steps 5 and 10 were not run: their expected results come from the named tests and the release workflow.

Statuses describe the assessed commit:

| Status | Meaning |
|---|---|
| Released in v0.3.2 | Part of the latest release |
| Merged, unreleased | On `main` at the assessed commit and in no release. Every commit after `v0.3.2` reports the version 0.3.2, so identify such a build by its commit. |
| Proposed | An open issue or pull request on 12 December 2026, not on `main` |

## Trust model

```mermaid
flowchart LR
  subgraph untrusted["Untrusted input"]
    checkout["Repository snapshot"]
    saved["Saved reports, SBOMs, image archives"]
  end
  subgraph operator["Operator input, outside the checkout"]
    config["Policy, exceptions, baseline, credential key, network policy, engine manifest, Mojo grammar"]
    installs["Engine installation and database cache"]
  end
  checkout --> crab["CRAB process"]
  saved --> crab
  config --> crab
  checkout --> engines["Engines in restricted child processes"]
  installs --> engines
  crab -->|"starts, imports raw reports"| engines
  crab --> results["Results folder"]
  results -->|"CI publication"| ci["CI platform"]
  crab -.->|"opt-in: ci --server, worker"| server["CRAB server"]
  crab -.->|"opt-in: analysis run"| provider["Model provider"]
  crab -.->|"setup: engines install, db update"| hosts["Release and database hosts"]
```

- **Untrusted.** CRAB treats the checkout, saved reports, SBOMs, image archives and all engine output as hostile data. It reads them without importing or running them, refuses engine executables inside the scanned directory and starts engines so that they ignore the configuration files a target can supply ([engines](integrations.md#engines)). Reports carry CRAB's messages and structured fields, not source fragments or secret values; `--keep-raw` and the analysis preview are the opt-in exceptions ([fields](data-handling.md#report-and-sbom-fields-that-reveal-metadata)).
- **Trusted.** The CRAB package, the Python interpreter, the operating system, the engine installation and database cache, and the operator's files: policy, exceptions, baseline, credential key, network policy, engine manifest and the native Mojo grammar that `--mojo-grammar` loads into the CRAB process. Keep them outside the checkout and outside writable CI workspaces.
- **Not a sandbox.** CRAB limits what engines inherit. It does not confine what a compromised engine or parser does with the file system and network access of its account. Scan code you do not trust in a container without a network.

## Deployment models

| Model | Privileges | Data flows | Trust boundaries | Residual risks |
|---|---|---|---|---|
| **Built-in scanning:** `scan --engines none` | The account that runs CRAB. It holds no token, only `CRAB_CREDENTIAL_KEY` if you key credential findings. No child process unless an SBOM is requested (Syft). The SQL, Jinja, Compose and Mojo parsers of the optional extras run inside the CRAB process. | Reads regular UTF-8 files of up to 1 MiB, skipping symbolic links, and the operator's inputs. Writes the results folder or standard output. No connection. | The checkout and saved reports are data; operator inputs are trusted ([trust model](#trust-model)). | CRAB's parsers and those of the extras handle hostile files without a sandbox. A pass covers only the built-in rules ([coverage](coverage.md)). Reports reveal project metadata ([fields](data-handling.md#report-and-sbom-fields-that-reveal-metadata)). |
| **Managed engines:** `engines install` and `db update` on a staging host, then `scan --engines auto`, `all` or names | Engines run as child processes of the same account with an allow-listed environment, a private working folder and home, closed standard input, discarded standard error, a timeout and, on POSIX, resource limits ([engines](integrations.md#engines)). Installing needs network access and write access to the engine folder. | Setup downloads pinned engines and rolling advisory databases ([transfers](#network-transfers)). In a scan, engines read the checkout and the cache and write raw reports to a private temporary folder; CRAB imports and deletes them unless `--keep-raw` keeps a copy. | Engines are third-party code reading hostile input. Without strict mode CRAB finds them through `--engine-path`, `CRAB_ENGINE_DIR` and `PATH`, so whoever sets the environment chooses the executable. Strict mode ([#92][i92]) runs only recorded installations; approved roots and versions that the environment cannot widen are proposed in [#93][i93]. | Engines are not sandboxed from the file system or the network: offline flags are not isolation. Database contents are not pinned. ShellCheck, Checkov and PSScriptAnalyzer honour inline suppressions in the target ([residual risks](integrations.md#residual-risks)). |
| **Isolated containers:** the scanner image with `--network none` | The image's uid 10001, or the runner's uid that the GitHub Action and Azure template pass. The documented `docker run`, the GitHub Action and the Azure template drop all capabilities and set `no-new-privileges` ([scanner image](ci.md#scanner-image)). Starting containers needs the container runtime, which is usually root-equivalent on the host. | The workspace is mounted read-only. The results and cache mounts are writable, and the GitHub Action also mounts its output and job summary files writable. The scan has no network; the image pull and an optional database update container use the network before it ([GitHub Action](data-handling.md#github-action)). | The image is the trusted base: verify its digest and attestation ([provenance](#publisher-and-release-provenance)). The host kernel separates the scan from the host. | A compromised engine still reaches the writable mounts and the kernel. A tag can move: run images by digest. No image is published under the `0.3.2` tag, so build one from a reviewed commit. The Jenkinsfile and the GitLab template leave capabilities to the agent or runner. |
| **Connected CI:** `ci` in the GitHub Actions, Azure Pipelines, GitLab CI or Jenkins templates, optionally with `--server` | The job's tokens: `security-events: write` for SARIF, the Actions runtime token for artifacts and, with `--server`, a `scan:upload` project token. `CRAB_CREDENTIAL_KEY` reaches the scan by name and is never sent. | `ci --server` posts the report and SBOM to your server ([connected mode](ci.md#standalone-and-connected-modes)). The platform publishes SARIF, artifacts, the job summary, annotations and the log. | The pipeline definition and its inputs, such as the network policy path and server URL, are trusted; the code under review is not. Take baselines and database caches from protected sources ([trusted baselines](ci.md#trusted-baselines)). | With a server URL the whole scan container has network access, and the GitLab template always uses the runner's network. CRAB does not control what the platform publishes or how long it keeps it ([CI templates](network.md#ci-templates)). |
| **Self-hosted:** `serve`, `worker` and optionally PostgreSQL with Docker Compose ([#48][i48]) | `api` and `worker` drop all capabilities and set `no-new-privileges`; the `db` service sets neither. Compose publishes the API in plain HTTP on `127.0.0.1:8080` only. Users are global admins or members, with maintainer or viewer roles per project ([users and roles](server.md#users-and-roles)). A `worker` token can claim every project's jobs and receive their source ([API tokens](server.md#api-tokens)). | Browsers and CI uploads reach the API through your TLS reverse proxy. Workers reach only the API, over an internal network; they read path sources under `./scan` or fetch from allowed Git hosts and return the report, SBOM and log tail. Only the API reaches PostgreSQL ([what runs where](guides/system-owners.md#what-runs-where)). | Path jobs stay inside `CRAB_SCAN_ROOTS` and the worker's `--scan-root`; a maintainer's job must also stay inside the project's `scan_path`, which only administrators set. Git sources stay off until enabled and connect only to checked addresses of allowed hosts ([workers](server.md#workers)). | Engines in a worker are not sandboxed from the rest of its container: all of `./scan` and the worker's environment, including its token and credential key ([access boundaries](guides/system-owners.md#access-boundaries)). Sign-in lockouts can be triggered deliberately ([#111][i111]). Stored scans, findings and job logs expire only when retention is configured, and finding history never expires ([what stays on disk](data-handling.md#what-stays-on-disk)). |

The models combine: CI templates and Compose workers run managed engines in the scanner image, and a CI job can upload every result to the server ([choose a deployment](guides/system-owners.md#choose-a-deployment)).

## Processes, PowerShell, files and transfers

### Child processes

CRAB starts these programs itself. Engines can start others: with `--online`, Checkov runs Helm.

| Process | Started by | When | Why | Controls |
|---|---|---|---|---|
| Engine executables; Bandit and Checkov through a launcher in their virtual environment | `scan`, `ci`, `sbom`, worker scans | The engine is selected and the target holds its file types; Syft only for an SBOM | CRAB delegates these checks | The engine run controls above; in strict mode a verified installation before each launch |
| Version probes such as `--version` | The same, and `engines` | Before an engine runs; `engines` probes every engine it finds | Record versions in the report and show drift | As above |
| `pwsh` | The same | See [PowerShell](#powershell) | PSScriptAnalyzer is a PowerShell module | Fixed command and pinned module |
| `python -I -S engine_guard.py` (POSIX) | Engine runs | Every engine launch | Ends the engine's process group when the scan ends by any route | Standard library only; imports neither CRAB nor the target |
| `taskkill /PID … /T /F` (Windows) | Engine runs | A timeout or a stopped scan | Ends the engine's process tree | — |
| `python -I -m venv`, then `pip install --require-hashes --no-deps --only-binary :all:` | `engines install` | Installing Bandit or Checkov | One environment per pip engine | Hash-locked requirement files ([installing engines](integrations.md#installing-engines)) |
| `trivy image --download-db-only` and `--download-java-db-only` | `db update` | Preparing Trivy's databases | Trivy fetches its own databases | Under a network policy only with `engine_network: allow` |
| `python -m crab_risk_scan scan` | `worker` | Each job | The same scan as the command line | A private job folder as working directory and temporary folder |
| `git` | `worker --allow-git` | Jobs with a Git source | Fetch the job's source | Allowed hosts, a pinned address, a minimal environment, no credential helpers, hooks, LFS or submodules ([workers](server.md#workers)) |

CRAB does not build, install or run the scanned project and starts no package manager for it; pip runs only in `engines install`. Checkov's Helm rendering with `--online` is the exception among engines: `helm template --dependency-update` downloads chart dependencies and writes them into the target ([engines](integrations.md#engines)).

### PowerShell

- **When.** Only for the PSScriptAnalyzer engine, with PowerShell 7. A scan starts `pwsh` when the engine is selected (`auto`, `all` or by name), the target holds `.ps1`, `.psm1` or `.psd1` files and PowerShell is found. The `engines` command starts it whenever it finds `pwsh` and the pinned module, without any PowerShell files, to read the module version. A scan with `--engines none` or without `psscriptanalyzer` starts no PowerShell.
- **Command.** The version probe runs `pwsh -NoLogo -NoProfile -NonInteractive -Command` with `(Import-PowerShellDataFile -LiteralPath $env:CRAB_PSSA_MANIFEST -ErrorAction Stop).ModuleVersion`. The scan runs the same options with a fixed command that calls the packaged [`psscriptanalyzer.ps1`](../crab_risk_scan/engines/psscriptanalyzer.ps1). Paths, rules and the module manifest travel as `CRAB_PSSA_*` environment variables, so no target path enters the command text. The exporter loads the pinned module by its absolute manifest, ignores `PSModulePath` and the target's `PSScriptAnalyzerSettings.psd1`, and analyzes scripts without running them. On POSIX the parent of `pwsh` is the engine guard; on Windows it is the CRAB process.
- **Execution policy.** On `main`, CRAB passes no `-ExecutionPolicy` argument: the host policy decides ([#95][i95]). A refused exporter fails the input with `execution_policy` and the scan exits 2. v0.3.2 passes `-ExecutionPolicy Bypass` ([v0.3.2 source][v032-bypass]).
- **Application control and EDR.** Expect `pwsh` with the options above as a child of Python. To allow it narrowly, allow the installed `psscriptanalyzer.ps1` and the pinned module folder, or sign the exporter under `AllSigned` and sign it again after each upgrade ([PowerShell execution policy](integrations.md#powershell-execution-policy)).

### File writes

- **Where you point CRAB.** Reports, SBOMs, `crab-run.json` and the Code Quality file go to `--output`, `--output-dir` or the `ci` results folder. On `main`, new files are 0600 and new folders 0700 on POSIX, and a folder reached through a link inside the scanned or working directory is refused ([#98][i98], [output files](reporting.md#output-files-and-directories)). A results folder inside the checkout is still allowed: choose one outside it.
- **Private temporary folders.** Engine working folders, raw reports and a private home live in the system temporary folder and are removed after the run. On Windows, CRAB copies the operator's `CurrentUser` PowerShell policy entries into that private profile.
- **Setup.** `engines install` writes the engine folder and, with `--manifest`, the engine manifest; `db update` writes the database cache.
- **Server.** The SQLite data folder, the token file of `admin create-token --output-file` and each worker job's private folder ([SQLite data directory](server.md#sqlite-data-directory)).
- **Opt-in sensitive files.** `--keep-raw` copies raw engine reports, which can hold source and secret context. The analysis preview holds redacted excerpts, and the ChatGPT token store holds account tokens.
- **Into the target.** CRAB refuses an engine workspace, database cache or `--keep-raw` folder inside the scanned directory. What lands there is a results folder you place there and, with `--online`, the chart dependencies of Checkov's Helm rendering.

[What stays on disk](data-handling.md#what-stays-on-disk) lists each location with its protection and retention.

### Network transfers

A default scan opens no connection of its own. Engines run with their offline flags and without proxy variables, but CRAB does not firewall them.

| Operation | Default | Connects | Under a network policy ([#94][i94]) |
|---|---|---|---|
| `engines install` | Off | CRAB to GitHub release downloads and Checkov's upstream wheel; pip to PyPI for Bandit and Checkov | Purpose `engines`; pip only with `engine_network: allow` |
| `db update` | Off | CRAB to the OSV archive storage; Trivy to the registries it chooses | Purpose `databases`; Trivy only with `engine_network: allow` |
| `scan --online`, `ci --online` | Off | Engines, to destinations CRAB cannot see | Refused unless `engine_network: allow` |
| `ci --server` | Off | CRAB to your server, with a `scan:upload` token | Purpose `upload` |
| `worker` | — | CRAB to the server with the worker token; with `--allow-git`, git to allowed hosts | Purposes `server` and `git` |
| `analysis run`, `analysis chatgpt` | Off; `run` needs the preview's digest as consent | CRAB to the configured model provider | Purpose `analysis` |
| CI publication, image pulls | On in the templates | The CI platform and the container runtime | Not controlled by CRAB |

The network policy is merged, unreleased: v0.3.2 has none. [Network communication and data handling](data-handling.md#what-leaves-the-scan-environment) lists the payload and credential of every operation.

## Publisher and release provenance

### Who publishes CRAB

| Channel | Identity to check |
|---|---|
| Source | `https://github.com/jarhu/crab-risk-scan`. Release tags must name commits on `main` ([release settings](ci.md#release-settings)). |
| PyPI | Project `crab-risk-scan`, uploaded by its trusted publisher: repository `jarhu/crab-risk-scan`, workflow `release.yml`, environment `pypi` |
| GitHub Release | Tag `v<VERSION>`, with assets attested by `.github/workflows/release.yml@refs/tags/v<VERSION>` |
| Images | `ghcr.io/jarhu/crab-risk-scan` (scanner) and `ghcr.io/jarhu/crab-risk-scan-server`, used by digest |

### Releases after 11 December 2026

The release workflow from [#97][i97] attaches `SHA256SUMS` and a release manifest to the GitHub Release. It attests the wheel, the sdist, `SHA256SUMS`, the manifest and both image indexes with GitHub artifact attestations. [Verifying a release](ci.md#verifying-a-release) gives the commands. Each `gh attestation verify` must exit 0 with the full identity: repository, workflow at the tag, tag, commit and no self-hosted runners. Do not drop an option to make a check pass. A release counts as verified only after its `evidence` job passed.

### v0.3.2

v0.3.2 predates that workflow. Its [tag run][run-v032] (attempt 1, 6 December 2026) uploaded the wheel and sdist to PyPI with PEP 740 attestations from the `pypi` environment of `release.yml`. The step after the upload, which checks the published files before images are promoted, failed. Image promotion and the post-publication checks were skipped, and a re-run still awaits approval ([#260][i260]). As a result:

- The PyPI wheel `crab_risk_scan-0.3.2-py3-none-any.whl` has SHA-256 `8c512b349676956be938e9b721400f6bdc7af194de3d2a8f40ed3a879a70849c`, and its [PEP 740 provenance][pypi-v032] names the publisher above. It shows who uploaded the file, not the commit it was built from.
- The GitHub Release has no assets: no `SHA256SUMS` and no release manifest. `gh attestation verify` finds no attestation for the wheel (HTTP 404).
- Neither `ghcr.io/jarhu/crab-risk-scan:0.3.2` nor `ghcr.io/jarhu/crab-risk-scan-server:0.3.2` exists.

v0.3.2 also lacks every control marked "merged, unreleased" in [control status](#control-status). To evaluate those, build from a reviewed commit and record its SHA.

### Engines, images and dependencies

| Component | Pinned by | Not covered |
|---|---|---|
| Opengrep, Gitleaks, ShellCheck, Trivy, OSV-Scanner, Syft | SHA-256 of each platform asset in [`engines.lock.json`](../crab_risk_scan/engines.lock.json), taken from the GitHub release asset digests and checked before use | Upstream signatures. A lock update trusts the digest published at that time. |
| Bandit, Checkov | Hash-locked wheels. Checkov's wheel is rebuilt from a hash-checked upstream wheel and must match its locked hash. | The locked set is reviewed only when it is regenerated |
| PSScriptAnalyzer | SHA-256 of the nupkg, recorded after it matched the PowerShell Gallery SHA-512 | PowerShell itself outside the scanner image |
| Scanner and server images | Base images and Dockerfile frontend by digest, hash-locked Python requirements, checksum-pinned PowerShell ([pinned image inputs](ci.md#pinned-image-inputs)) | Debian packages in the scanner image, installed from the mirrors at build time |
| Advisory databases | Nothing: their contents change with each `db update` | Record their hashes with your evidence |
| Engines installed on a host | The engine manifest, checked before each launch in strict mode ([engine integrity manifest](integrations.md#engine-integrity-manifest)) | The manifest is only as safe as where it is stored |

### Repository checks

OpenSSF Scorecard runs weekly on `main` and publishes to the [Scorecard viewer](https://scorecard.dev/viewer/?uri=github.com/jarhu/crab-risk-scan) ([#99][i99], [repository security checks](ci.md#repository-security-checks)); no check below 10 has been accepted as an exception. Workflows pin every action to a commit, and GitHub's CodeQL default setup analyzes pushes to `main`. These describe how CRAB is developed, not a particular build: verify the build itself ([step 1](#1-identify-and-verify-the-build)).

## Control status

| Control | Status | Documentation | Evidence at the assessed commit |
|---|---|---|---|
| Engine runs: allow-listed environment, private working folder and home, closed standard input, timeout, POSIX resource limits | Released in v0.3.2 | [Engines](integrations.md#engines) | [test_engines.py][t-eng] `test_restricted_environment_and_private_directories`, `test_timeout` |
| Engine executables inside the scanned directory refused; target configuration of Bandit, Gitleaks and Checkov ignored | Released in v0.3.2 | [Engines](integrations.md#engines) | [test_engines.py][t-eng] `test_rejects_executables_inside_target`, `test_bandit_ignores_target_configuration` |
| Engine downloads checked against pinned SHA-256; unsafe archive members refused | Released in v0.3.2 | [Installing engines](integrations.md#installing-engines) | [test_engines.py][t-eng] `test_checksum_mismatch_installs_nothing`, `test_archive_traversal_rejected` |
| Engine guard ends the engine when the scan ends by any route (POSIX) | Merged, unreleased | [Discovery and execution](architecture.md#discovery-and-execution) | [test_engines.py][t-eng] `test_killing_the_scan_kills_the_engine_and_its_children` |
| Engine integrity manifest and strict mode ([#92][i92]) | Merged, unreleased | [Engine integrity manifest](integrations.md#engine-integrity-manifest) | [test_engine_integrity.py][t-int] `test_changed_components_never_run_and_have_no_fallback`, `test_invalid_manifests_never_reach_execution` |
| Engine discovery policy: approved roots and versions that `PATH`, environment variables and repository configuration cannot widen, for CLI, CI and worker scans ([#93][i93]) | Proposed: [PR #249][p249] | — | None on `main` |
| Network policy for CRAB's own connections ([#94][i94]) | Merged, unreleased | [Network policy](network.md) | [test_network_policy.py][t-net] `test_online_scans_are_refused_before_engines_start`, `test_requests_with_credentials_or_data_never_follow_redirects`, `test_extra_policies_only_narrow_the_system_policy` |
| Scan container without a network in the GitHub Action, Azure Pipelines and Jenkins templates when no server is set | Released in v0.3.2 | [Engine traffic and isolation](network.md#engine-traffic-and-isolation) | [test_delivery.py][t-del] `test_credential_key_reaches_only_the_scan_by_name_offline_and_connected` |
| Host PowerShell execution policy respected ([#95][i95]) | Merged, unreleased; v0.3.2 passes `-ExecutionPolicy Bypass` | [PowerShell execution policy](integrations.md#powershell-execution-policy) | [test_engines.py][t-eng] `test_policy_exit_maps_to_execution_policy`; [test_live_powershell.py][t-ps] `test_policy_that_refuses_the_exporter_fails_coverage` |
| Private output files and link checks ([#98][i98]) | Merged, unreleased | [Output files and directories](reporting.md#output-files-and-directories) | [test_output_safety.py][t-out] `test_new_file_in_new_private_directories`, `test_linked_folder_and_ancestor_inside_the_scan_are_refused` |
| Release checksums, manifest and attestations of the wheel, sdist and images ([#97][i97]) | Merged, unreleased; applies from the first release after 11 December 2026 | [Verifying a release](ci.md#verifying-a-release) | [test_release_qualification.py][t-rel] `test_changed_distribution_bytes_are_rejected`, `test_incorrect_source_identity_is_rejected`; [test_delivery.py][t-del] `test_wheel_and_sdist_are_attested_before_upload_without_build_steps` |
| PyPI trusted publishing with PEP 740 attestations | Released in v0.3.2 | [Verifying a release](ci.md#verifying-a-release) | The [v0.3.2 provenance][pypi-v032], checked in [step 1](#1-identify-and-verify-the-build) |
| Actions pinned by commit, images by digest, Python requirements by hash | Released in v0.3.2 | [Pinned image inputs](ci.md#pinned-image-inputs) | [test_delivery.py][t-del] `test_actions_are_pinned_by_commit`, `test_dockerfile_bases_and_frontend_are_pinned_by_digest`, `test_every_pinned_requirement_has_hashes` |
| OpenSSF Scorecard ([#99][i99]) | Merged, unreleased | [Repository security checks](ci.md#repository-security-checks) | [test_delivery.py][t-del] `test_one_scorecard_job_holds_only_the_signing_permission` |
| Server sign-in: scrypt passwords, digests of sessions and tokens, throttling, security headers | Released in v0.3.2 | [Security notes](server.md#security-notes) | [test_server.py][t-srv] `test_login_throttling_after_repeated_failures`, `test_token_scopes`, `test_health_needs_no_credentials` |
| Worker confinement: scan roots, administrator-set scan path, allowed Git hosts at pinned addresses, no redirects for authenticated calls | Released in v0.3.2 | [Workers](server.md#workers) | [test_worker.py][t-wrk] `test_worker_rejects_paths_outside_its_scan_roots`, `test_git_rejects_internal_addresses_and_unlisted_hosts`, `test_authenticated_worker_request_stops_at_redirect`; [test_server.py][t-srv] `test_maintainer_path_jobs_stay_inside_the_scan_path` |
| Keyed credential identity (`CRAB_CREDENTIAL_KEY`) | Released in v0.3.2 | [Credential identity](integrations.md#credential-identity) | [test_architecture.py][t-arc] `test_credential_fingerprints_require_a_project_key_and_exact_source` |
| Offline verification of scanned images' signatures and provenance ([#89][i89]) | Merged, unreleased | [Image signatures and provenance](integrations.md#offline-image-signature-and-provenance-verification-89) | [test_sigstore_verify.py][t-sig] `test_tampering_is_invalid`; [test_image_trust.py][t-trust] `test_untrusted_signers` |
| Report Analysis: consent to the previewed payload, the `analysis` purpose, gates unchanged | Merged, unreleased | [Report Analysis](analysis.md) | [test_analysis_run.py][t-ana] `test_consent_mismatch_refuses_before_any_request`, `test_run_loads_system_and_env_network_policy_and_offline_refuses_remote` |
| CIS Docker and OWASP container policy profiles ([#90][i90]) | Proposed: [PR #251][p251] | — | None on `main` |
| PSScriptAnalyzer records suppressed in the target ([#127][i127]) | Proposed: [PR #256][p256] | [Residual risks](integrations.md#residual-risks) | None on `main` |

## Review checklist

Run the steps against the build you intend to deploy, from a directory outside every checkout, with `/path/to/crab` standing for a checkout of that build. The commands use `$HOME/crab-review` as a scratch folder; create it first with `mkdir -p "$HOME/crab-review"`. Each step names its prerequisites, the expected result and the tests that prove the behaviour in CI. Steps 4 and 7 to 9 need a build after `v0.3.2`.

### 1. Identify and verify the build

Every later result describes this build only. For a release published after 11 December 2026, follow [verifying a release](ci.md#verifying-a-release): every `gh attestation verify` exits 0, the downloaded wheel matches `SHA256SUMS` and each image tag resolves to the digest in the release manifest. For v0.3.2, only the publisher of the PyPI files can be checked:

```sh
python -m pip install pypi-attestations
pypi-attestations verify pypi --repository https://github.com/jarhu/crab-risk-scan "pypi:crab_risk_scan-0.3.2-py3-none-any.whl"
```

Expected: `OK: crab_risk_scan-0.3.2-py3-none-any.whl` and exit 0; with any other `--repository`, exit 1. For a source build, record the full commit SHA and, after `git -C /path/to/crab fetch origin`, check that `git -C /path/to/crab merge-base --is-ancestor SHA origin/main` exits 0.

Evidence: [test_release_qualification.py][t-rel] `test_changed_distribution_bytes_are_rejected`, `test_incorrect_source_identity_is_rejected`, `test_mismatched_image_digests_are_rejected`; [test_delivery.py][t-del] `test_documented_verification_pins_the_source_identity`.

### 2. Run CRAB's own tests

In the checkout of the build, as in the [contributor workflows](../AGENTS.md):

```sh
python -m pip install -e '.[docx,server,dev]'
python -m unittest discover -s tests -v
```

Expected: `OK`. Tests that need installed engines, the PSScriptAnalyzer module, PostgreSQL, cosign, optional parsers or POSIX features are skipped where those are missing; the release workflow runs the full matrix, live engines included. On Windows, enable Developer Mode or run as an administrator: a few tests create symbolic links without checking that Windows allows it, and fail with `WinError 1314` otherwise ([#261][i261]).

Evidence: the [Test workflow run][run-test] on the assessed commit.

### 3. Scan with the built-in rules

Any build, into a results folder that does not exist yet:

```sh
crab-risk-scan scan /path/to/crab/examples/demo --engines none --output-dir "$HOME/crab-review/builtin"
echo $?
```

Expected: `1`. `report.json` holds two `review` findings, `CRAB-CTR-001` and `CRAB-PY-001`, beside `report.sarif`, `report.md`, `report.html` and `report.csv`. With a build after `v0.3.2` on POSIX, the new folder has mode 0700 and each file 0600.

Evidence: [test_readme.py][t-readme] `test_demo_scan_matches_walkthrough`; [test_output_safety.py][t-out] `test_new_file_in_new_private_directories`.

### 4. Refuse engine traffic with a network policy

Save this offline policy as `$HOME/crab-review/offline.json`:

```json
{"version": 1, "mode": "offline"}
```

```sh
crab-risk-scan scan /path/to/crab/examples/demo --engines none --online --network-policy "$HOME/crab-review/offline.json" --output-dir "$HOME/crab-review/online"
echo $?
```

Expected: `2`, and stderr reports `--online is refused by the network policy` before any engine starts; no results folder is created. Without `--online`, the command exits 1 as in step 3.

Evidence: [test_network_policy.py][t-net] `test_online_scans_are_refused_before_engines_start`, `test_refused_destinations_are_never_contacted`, `test_extra_policies_only_narrow_the_system_policy`.

### 5. Isolate the scan at the network layer

The scanner image of the build, by digest, and Docker. From the directory to scan:

```sh
mkdir -p "$HOME/crab-results" "$HOME/crab-cache"
docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges --user "$(id -u):$(id -g)" -e HOME=/tmp \
  -v "$PWD:/work:ro" -v "$HOME/crab-results:/out" -v "$HOME/crab-cache:/cache" \
  IMAGE@sha256:DIGEST ci . --output-dir /out --cache-dir /cache
```

Expected: the policy's exit status, with the same findings and coverage as a run of the same build with network access, because scans use offline flags. An applicable engine whose database is missing from `/cache` makes the scan incomplete (exit 2). Do not substitute `unshare -rn` ([known limitations](#known-limitations)).

Evidence: [test_delivery.py][t-del] `test_workspace_is_read_only_and_only_outputs_are_writable`, `test_credential_key_reaches_only_the_scan_by_name_offline_and_connected`; the release workflow also scans with each image under `--network none` on amd64 and arm64.

### 6. Check the engine inventory

After `engines install` on the host that scans, with `CRAB_ENGINE_DIR` set to the absolute path of the installation's `bin` folder, from a folder outside the engine installation and every checkout:

```sh
crab-risk-scan engines --json
```

Expected: each engine you rely on has `status` `ok` and a `version` equal to `pinned`. Each `path` lies in your engine folder, except for PSScriptAnalyzer, whose `path` names the separately installed `pwsh`: check that location yourself. `version_mismatch`, or a path you did not expect, means another executable would run. With `pwsh` and the pinned module present, the command starts PowerShell once to read the module version.

Evidence: [test_engines.py][t-eng] `test_pinned_versions_and_digests`; [test_live_engines.py][t-live] `test_auto_records_every_engine`.

### 7. Detect a changed engine in strict mode

A disposable installation, here of Gitleaks:

```sh
crab-risk-scan engines install --dest "$HOME/crab-review/engines" --engine gitleaks --manifest "$HOME/crab-review/engines-manifest.json"
crab-risk-scan engines --engine-manifest "$HOME/crab-review/engines-manifest.json"
printf x >> "$HOME/crab-review/engines/bin/gitleaks"
crab-risk-scan engines --engine-manifest "$HOME/crab-review/engines-manifest.json"
echo $?
```

Expected: the first check exits 0 with `gitleaks` `ok` and the other engines `not_in_manifest`. After the change, `gitleaks` is `integrity_failed`, stderr says `the executable changed since the manifest was written`, and the command exits 2. A scan with `--engine-manifest` and `--engines gitleaks` then records Gitleaks as `failed` with reason `integrity_failed` and exits 2. On Windows the file is `gitleaks.exe`.

Evidence: [test_engine_integrity.py][t-int] `test_changed_components_never_run_and_have_no_fallback`, `test_a_change_after_the_probe_is_caught_before_the_scan`, `test_invalid_manifests_never_reach_execution`; [test_live_engines.py][t-live] `test_strict_mode_verifies_the_installed_engines`.

### 8. Check the PowerShell execution policy (Windows)

PowerShell 7, the pinned module from `engines install --engine psscriptanalyzer` and `CRAB_ENGINE_DIR` set to that installation's `bin` folder. In PowerShell:

```powershell
pwsh -NoProfile -Command 'Get-ExecutionPolicy -List'
New-Item -ItemType Directory ps-review | Out-Null
Set-Content ps-review\plain.ps1 'function Set-Login { param([string] $Password) $Password }'
crab-risk-scan scan ps-review --engines psscriptanalyzer --output-dir ps-allowed
$env:PSExecutionPolicyPreference = 'AllSigned'
crab-risk-scan scan ps-review --engines psscriptanalyzer --output-dir ps-refused
Remove-Item Env:PSExecutionPolicyPreference
```

Expected: under the default `RemoteSigned`, the first scan imports PSScriptAnalyzer as `complete` with a `PSAvoidUsingPlainTextForPassword` finding and exits 1. Under `AllSigned`, PowerShell refuses the unsigned exporter: the input is `failed` with reason `execution_policy`, and the scan exits 2 without printing source or paths. The `pwsh` command line has no `-ExecutionPolicy` argument.

Evidence: [test_engines.py][t-eng] `test_pssa_forwards_the_process_execution_policy_unchanged`, `test_policy_exit_maps_to_execution_policy`; [test_live_powershell.py][t-ps] `test_policy_that_refuses_the_exporter_fails_coverage`, `test_target_cannot_replace_the_trusted_analyzer`.

### 9. Refuse output folders behind links

On POSIX; on Windows, create a junction with `mklink /J` instead:

```sh
cd "$HOME/crab-review" && cp -r /path/to/crab/examples/demo app && mkdir elsewhere && ln -s ../elsewhere app/out
crab-risk-scan scan ./app --engines none --output-dir ./app/out/results
echo $?
```

Expected: `2` with `cannot write outputs: …: is a symbolic link inside the scanned or working directory`; `elsewhere` stays empty.

Evidence: [test_output_safety.py][t-out] `test_linked_folder_and_ancestor_inside_the_scan_are_refused`, `test_junction_inside_the_scan_is_refused`, `test_network_and_device_paths_are_refused_before_any_access`.

### 10. Check CI publication and isolation

A GitHub Actions workflow with the action of the build, without `server-url`, and with `upload-sarif: 'false'`, `artifact-name: ''` and `annotations: '0'` ([example](data-handling.md#github-actions-without-sarif-or-artifacts)).

Expected: the action runs the scan container with `--network none`. The run uploads no SARIF and no artifact and adds no annotations, but still writes the job summary, the action's outputs and the job log. With `server-url`, the scan container uses the runner's network.

Evidence: [test_delivery.py][t-del] `test_credential_key_reaches_only_the_scan_by_name_offline_and_connected`, `test_workspace_is_read_only_and_only_outputs_are_writable`; [test_runner.py][t-run] `test_github_summary_annotations_and_outputs`.

### 11. Check the self-hosted boundaries

In the checkout of the [Compose deployment](guides/system-owners.md#deploy-with-docker-compose-and-sqlite):

```sh
docker compose --profile postgres config --format json | jq '{services: (.services | map_values({cap_drop, security_opt, ports: [.ports[]? | "\(.host_ip):\(.published)"], networks: (.networks | keys)})), internal: (.networks | map_values(.internal // false))}'
docker compose exec api crab-risk-scan admin list-tokens
```

Expected: `api` and `worker` show `cap_drop` `["ALL"]` and `security_opt` `["no-new-privileges:true"]`; `db` shows `null` for both. Only `api` publishes a port, `127.0.0.1:8080`. `worker` is only on `workers` and `db` only on `database`, and both networks are internal. Tokens are listed by prefix, never in full; keep tokens with scope `worker` to your workers, because each can claim every project's jobs.

Evidence: [test_server.py][t-srv] `test_token_scopes`, `test_maintainer_path_jobs_stay_inside_the_scan_path`; [test_worker.py][t-wrk] `test_worker_rejects_paths_outside_its_scan_roots`, `test_git_rejects_internal_addresses_and_unlisted_hosts`; [test_delivery.py][t-del] `test_compose_worker_passes_the_override_for_a_plaintext_server`.

Release evidence lives in the GitHub Release assets and attestations of each release, the `release-evidence-*` and `published-evidence-*` artifacts of its tag run (Actions artifacts expire), and for 0.3.0 in the [release decision](release-0.3.0.md). Record the build, the checklist results and the hashes of the database cache with your own approval.

## Known limitations

- **Isolation.** Engines and parsers are not sandboxed; offline flags and a network policy do not confine them ([engine traffic](network.md#engine-traffic-and-isolation)). With a server URL every template gives the scan container network access, and the GitLab template always does. The Jenkinsfile and the GitLab template set no capability options.
- **`unshare -rn`.** As an unprivileged user, a build after `v0.3.2` exits 2 under `unshare -rn` before scanning: inside the namespace, root-owned directories belong to uid 65534, so the [path check](network.md#path-checks) of the system network policy refuses `/`. Observed on Linux (WSL 2) at the assessed commit; the [isolated scan example](data-handling.md#isolated-scan) now uses `docker run --network none` ([#259][i259]). Keep system policy ownership visible inside the container.
- **Windows.** POSIX resource limits do not apply, timeouts end process trees with `taskkill`, and CRAB does not check the ACLs of the system network policy, the engine manifest, the engine installation or the PowerShell folder.
- **Engine integrity.** Verification and launch are not atomic: an account that can change the installation can replace a file between them ([limits](integrations.md#engine-integrity-manifest)). Without strict mode, `PATH` and `CRAB_ENGINE_DIR` choose the engine ([#93][i93]).
- **Detection.** ShellCheck, Checkov and PSScriptAnalyzer honour inline suppressions in the target ([#127][i127] for PSScriptAnalyzer). `--engines auto` skips missing engines, so exit 0 means the policy passed within the measured coverage. Advisory databases roll and are not pinned.
- **Supply chain.** Engine pins are digests recorded when the lock changed; CRAB does not verify upstream signatures. Release provenance does not cover the dependencies of the `server` and `docx` extras outside the images. v0.3.2 offers only PyPI publisher provenance, and every later commit reports the version 0.3.2.
- **Server.** A worker token is instance-wide, workers read all of `./scan`, and engines in a worker can reach its environment. The API speaks plain HTTP, so terminate TLS at your reverse proxy; CRAB does not filter inbound traffic. The Compose worker calls the API over plain HTTP, which a network policy refuses ([workers](server.md#workers)). Sign-in lockouts can be triggered deliberately ([#111][i111]). A lost or rotated credential key can show a credential that is still present as fixed ([#195][i195]). Stored scans and jobs expire only when retention is configured, finding history never expires, and backups hold every report stored when they were taken ([retention and deletion](server.md#retention-and-deletion)).
- **Data that leaves.** CRAB does not control CI publication or retention. `--keep-raw` and the analysis preview hold source excerpts, and Report Analysis sends redacted excerpts to the chosen provider after consent ([fields sent](analysis.md#fields-sent-and-not-sent)). Policy version 1 has no proxy support.

## Reassess when

- You move to another release or commit. Record its SHA: the version string does not distinguish commits after `v0.3.2`.
- [`engines.lock.json`](../crab_risk_scan/engines.lock.json), an engine requirement lock, a base image digest or a hash-locked image requirement changes.
- An engine, saved-report format, outbound destination, network policy purpose or Report Analysis provider is added.
- Your deployment changes: Git sources, `--online`, `ci --server`, PostgreSQL or several API instances, Windows scan hosts, or another CI template or runner.
- PowerShell, Python or the container runtime changes on a scan host.
- [#93][i93], [#90][i90], [#127][i127], [#111][i111], [#195][i195], [#259][i259] or [#260][i260] changes state, or a change alters a control in [control status](#control-status).
- A security advisory concerns CRAB or one of its engines.
- `tests/test_security_assessment.py` fails because a cited test was renamed or removed.
- A year has passed since the last assessment.

[Security policy](../SECURITY.md) · [Architecture](architecture.md) · [Network policy](network.md) · [Data handling](data-handling.md) · [Integrations](integrations.md) · [CI runner](ci.md) · [Server](server.md) · [System owners](guides/system-owners.md)

[i48]: https://github.com/jarhu/crab-risk-scan/issues/48
[i89]: https://github.com/jarhu/crab-risk-scan/issues/89
[i90]: https://github.com/jarhu/crab-risk-scan/issues/90
[i92]: https://github.com/jarhu/crab-risk-scan/issues/92
[i93]: https://github.com/jarhu/crab-risk-scan/issues/93
[i94]: https://github.com/jarhu/crab-risk-scan/issues/94
[i95]: https://github.com/jarhu/crab-risk-scan/issues/95
[i97]: https://github.com/jarhu/crab-risk-scan/issues/97
[i98]: https://github.com/jarhu/crab-risk-scan/issues/98
[i99]: https://github.com/jarhu/crab-risk-scan/issues/99
[i111]: https://github.com/jarhu/crab-risk-scan/issues/111
[i127]: https://github.com/jarhu/crab-risk-scan/issues/127
[i195]: https://github.com/jarhu/crab-risk-scan/issues/195
[i259]: https://github.com/jarhu/crab-risk-scan/issues/259
[i260]: https://github.com/jarhu/crab-risk-scan/issues/260
[i261]: https://github.com/jarhu/crab-risk-scan/issues/261
[p249]: https://github.com/jarhu/crab-risk-scan/pull/249
[p251]: https://github.com/jarhu/crab-risk-scan/pull/251
[p256]: https://github.com/jarhu/crab-risk-scan/pull/256
[run-test]: https://github.com/jarhu/crab-risk-scan/actions/runs/48957881520
[run-v032]: https://github.com/jarhu/crab-risk-scan/actions/runs/47687566322/attempts/1
[pypi-v032]: https://pypi.org/integrity/crab-risk-scan/0.3.2/crab_risk_scan-0.3.2-py3-none-any.whl/provenance
[v032-bypass]: https://github.com/jarhu/crab-risk-scan/blob/37e37cdffc07a6a47713e47c20142484d6b36c04/crab_risk_scan/engines.py#L521
[t-ana]: https://github.com/jarhu/crab-risk-scan/blob/7d3615bb7b03f9738190ab705cce4f9b5d87ac28/tests/test_analysis_run.py
[t-arc]: https://github.com/jarhu/crab-risk-scan/blob/7d3615bb7b03f9738190ab705cce4f9b5d87ac28/tests/test_architecture.py
[t-del]: https://github.com/jarhu/crab-risk-scan/blob/7d3615bb7b03f9738190ab705cce4f9b5d87ac28/tests/test_delivery.py
[t-eng]: https://github.com/jarhu/crab-risk-scan/blob/7d3615bb7b03f9738190ab705cce4f9b5d87ac28/tests/test_engines.py
[t-int]: https://github.com/jarhu/crab-risk-scan/blob/7d3615bb7b03f9738190ab705cce4f9b5d87ac28/tests/test_engine_integrity.py
[t-live]: https://github.com/jarhu/crab-risk-scan/blob/7d3615bb7b03f9738190ab705cce4f9b5d87ac28/tests/test_live_engines.py
[t-net]: https://github.com/jarhu/crab-risk-scan/blob/7d3615bb7b03f9738190ab705cce4f9b5d87ac28/tests/test_network_policy.py
[t-out]: https://github.com/jarhu/crab-risk-scan/blob/7d3615bb7b03f9738190ab705cce4f9b5d87ac28/tests/test_output_safety.py
[t-ps]: https://github.com/jarhu/crab-risk-scan/blob/7d3615bb7b03f9738190ab705cce4f9b5d87ac28/tests/test_live_powershell.py
[t-readme]: https://github.com/jarhu/crab-risk-scan/blob/7d3615bb7b03f9738190ab705cce4f9b5d87ac28/tests/test_readme.py
[t-rel]: https://github.com/jarhu/crab-risk-scan/blob/7d3615bb7b03f9738190ab705cce4f9b5d87ac28/tests/test_release_qualification.py
[t-run]: https://github.com/jarhu/crab-risk-scan/blob/7d3615bb7b03f9738190ab705cce4f9b5d87ac28/tests/test_runner.py
[t-sig]: https://github.com/jarhu/crab-risk-scan/blob/7d3615bb7b03f9738190ab705cce4f9b5d87ac28/tests/test_sigstore_verify.py
[t-srv]: https://github.com/jarhu/crab-risk-scan/blob/7d3615bb7b03f9738190ab705cce4f9b5d87ac28/tests/test_server.py
[t-trust]: https://github.com/jarhu/crab-risk-scan/blob/7d3615bb7b03f9738190ab705cce4f9b5d87ac28/tests/test_image_trust.py
[t-wrk]: https://github.com/jarhu/crab-risk-scan/blob/7d3615bb7b03f9738190ab705cce4f9b5d87ac28/tests/test_worker.py
