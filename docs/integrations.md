# Scanner integrations and policy

`crab-risk-scan scan DIRECTORY` runs the built-in rules, runs the installed engines that apply to the snapshot, imports saved reports and evaluates the policy. It writes one schema-3 report. Every engine and import appears in `imports` with its origin, status, version and rule pack.

```sh
crab-risk-scan engines install --dest /opt/crab/engines      # pinned engines, SHA-256 verified
export CRAB_ENGINE_DIR=/opt/crab/engines/bin
crab-risk-scan db update                                      # connected staging, after installing Trivy
crab-risk-scan scan "$TARGET" --sbom --output-dir results --policy policy.json --exceptions exceptions.json
crab-risk-scan scan "$TARGET" --engines none --bandit bandit.json --sarif codeql.sarif   # imports only
```

## Engine selection

| `--engines` | Behaviour |
|---|---|
| `auto` (default) | Runs installed engines whose file types are present. A missing engine is recorded as `skipped` with reason `not_installed`. |
| `all` | Same selection. A missing engine is recorded as `failed`, which makes the exit status 2. |
| `none` | Built-in rules and saved-report imports only. |
| `NAME[,NAME]` | Runs only the named engines: `opengrep`, `bandit`, `gitleaks`, `checkov`, `shellcheck`, `psscriptanalyzer`, `trivy`, `trivy-image` and `osv-scanner`. `osv` is accepted for `osv-scanner`, its producer name. A missing engine is `failed`. `trivy-image` requires `--image` or `--image-archive`. `auto`, `all` and `none` cannot be combined with names. An unknown name exits 2 without a report. |

An engine without matching files is `skipped` with reason `not_applicable` in every mode. An [engine discovery policy](#engine-discovery-policy) decides where engines may come from; it never changes which engines a selection asks for.

The `osv` alias applies only to engine selection (`--engines`, job and schedule options, CI template inputs). `engines install --engine` and `--engine-path` take the tool name `osv-scanner`, and reports record the import with producer `osv`.

| Status | Meaning | Reasons |
|---|---|---|
| `complete` | The engine finished and its report was imported | |
| `partial` | The engine or its report flagged unparsed files. Findings are kept. The report lists a `producer_partial` error. | |
| `failed` | No usable report. The report lists a `producer_failed` or `invalid_report` error. | `not_installed`, `invalid_engine_path`, [engine policy reasons](#engine-discovery-policy) (`engine_location_unapproved`, `engine_link_escapes`, `engine_unprotected`, `version_not_approved`, `version_mismatch`), `exit_status`, `timeout`, `launch_failed`, `missing_report`, `invalid_report[.DETAIL]` ([details](#reason-identifiers)), `database_missing`, `cache_inside_target`, `work_dir_inside_target`, `execution_policy`, `execution_policy_unreadable` ([PowerShell execution policy](#powershell-execution-policy)) |
| `skipped` | The engine did not run, and no error is recorded | `not_applicable`, `not_installed` (auto), `engine_location_unapproved` (auto, found only outside the approved roots), `no_packages` (OSV exit 128) |

## Engines

| Engine | Producer | Pinned | Runs when the target has | Offline and isolation flags | Exit status classification |
|---|---|---|---|---|---|
| opengrep | opengrep | 2.0.0 | Files in the languages of the packaged `opengrep-v1.yml` pack | `--enable-interfile` for rules that opt in; `--project-root` resolves modules from the scan target, even inside a larger checkout. `--no-git-ignore`, `--disable-nosem`, `--x-ignore-semgrepignore-files`. The pack is copied into the private cwd. | 0 complete, any other value failed |
| bandit | bandit | 1.9.4 | `.py`, `.pyw` | `--ini` with an empty private file (ignores the target `.bandit`), `--ignore-nosec` | 0 or 1 complete, other failed |
| gitleaks | gitleaks | 8.28.0 | Any file | `dir` mode, `--redact`, `--config` with a private `[extend] useDefault = true` file (ignores the target `.gitleaks.toml`), `--ignore-gitleaks-allow`, `--exit-code 99` | 0 or 99 complete, other failed |
| checkov | checkov | 3.2.495+crab.1 | Terraform, Bicep, Dockerfile, GitHub Actions, YAML or JSON; Helm charts only with `--online` | `--directory=DIR` as one token plus an empty private `--config-file`, so Checkov does not load the target `.checkov.yaml`. Also `--skip-download`, `--skip-results-upload`, `--download-external-modules false`, `--compact`, `--soft-fail`, and `--framework` limited to the file types present. The `helm` framework runs `helm template --dependency-update`, which downloads chart dependencies and writes them into the target, so it is selected only with `--online`. | 0 complete, other failed |
| shellcheck | shellcheck | 0.11.0 | `.sh`, `.bash`, `.ksh`, `.bats`, or a regular file without a shell extension whose first line is a `sh`, `bash`, `dash` or `ksh` shebang, directly or through `env` (first 256 bytes; files such as `.py`, `.json`, `.md`, `.txt`, `.zsh`, images and archives not probed; symlinks and special files skipped; `zsh`, `busybox` and unsuffixed `bats` scripts not selected); engine runs record pack `crab-shellcheck-v2` | `--norc`, explicit file list in batches of 200, no `-x` | 0 or 1 complete, 2 partial, other failed |
| psscriptanalyzer | psscriptanalyzer | 1.24.0 (module) | `.ps1`, `.psm1`, `.psd1` | `pwsh -NoLogo -NoProfile -NonInteractive -Command` runs the packaged [exporter](../crab_risk_scan/engines/psscriptanalyzer.ps1) under the host [execution policy](#powershell-execution-policy). Paths, rules and the trusted manifest travel as environment variables. The exporter passes individual files, explicit settings and `-IncludeSuppressed`, ignoring the target's `PSScriptAnalyzerSettings.psd1`. | 0 complete, 3 failed (`execution_policy`), other failed |
| trivy | trivy | 0.76.2 | A lockfile or manifest | `filesystem --scanners vuln --pkg-types library --include-dev-deps --skip-db-update --skip-java-db-update --offline-scan --skip-version-check --disable-telemetry --cache-dir CACHE/trivy`, empty private `--config` and `--ignorefile` | 0 complete, other failed |
| trivy-image | trivy-image | 0.76.2 | `--image REF` or `--image-archive PATH` | `image --pkg-types os,library` with local runtime sources for offline references or `--input` for verified archives | 0 complete, other failed |
| osv-scanner | osv | 2.7.1 | A lockfile or manifest | `scan source --recursive --no-ignore --all-packages --offline-vulnerabilities --no-resolve`, empty private `--config` (ignores the target `osv-scanner.toml`), `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=CACHE/osv` | 0 to 126 complete, 128 skipped (no packages), other failed |
| syft | (inventory) | 1.32.0 | `--sbom`, or a `.cdx.json` or `.spdx.json` output | `--source-name` set to the folder name, `SYFT_CHECK_FOR_APP_UPDATE=false` | 0 complete, other failed |

`--online` drops the Trivy offline flags, drops the OSV `--offline-vulnerabilities --no-resolve` flags and passes the proxy variables `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` and `SSL_CERT_FILE` and `SSL_CERT_DIR` through. A [network policy](network.md) refuses `--online` unless it sets `engine_network` to `allow`.

**Dependency coverage.** Trivy includes development dependencies in filesystem scans where supported (npm, Yarn and Gradle in 0.76.2). Its rule pack is `trivy-db-v2` for filesystems and `trivy-db` for images, with `@YYYY-MM-DD` appended when the database date is available.

OSV-Scanner searches files even when the checkout's `.gitignore` lists them. It reports packages with and without advisories. CRAB counts each normalized lockfile path once in `imports[].targets` if at least one package has a name, version and ecosystem. This excludes files with only unversioned packages. Only advisories produce findings. A lockfile can stay in scope after its last finding is fixed. A lower count leaves missing findings unverified. Equal counts cannot detect one source replacing another. The rule packs are `osv-offline-v2` and `osv-online-v2`. [Raw OSV reports](#keeping-raw-engine-reports) can include names and versions of packages with no findings.

Every engine run uses these controls:

| Control | Implementation |
|---|---|
| Executable | Found through `--engine-path NAME=/abs/path`, then `CRAB_ENGINE_DIR`, then absolute `PATH` entries. An executable inside the scanned directory is always rejected. On Windows only `.exe` files are accepted. In strict mode, only the verified installation from the [engine manifest](#engine-integrity-manifest) runs. Under a `managed` or `strict` [engine discovery policy](#engine-discovery-policy), only approved installations in the policy's roots run, and `CRAB_ENGINE_DIR` and `PATH` are ignored. |
| Environment | Allow-list of system variables. `PATH` loses relative entries and entries inside the target; under a `managed` or `strict` engine policy it is only the approved roots' `bin` folders and the system folders. `HOME`, `USERPROFILE`, `XDG_*`, `APPDATA`, `LOCALAPPDATA`, `TMP` and `TEMP` point into a private directory. Telemetry and update checks are off. PSScriptAnalyzer runs also receive the operator's PowerShell execution policy (see below). |
| Working directory | A fresh private directory outside the target, so engines never load configuration from the target as their cwd |
| Input and output | stdin is closed. stderr is discarded because diagnostics can quote source. Reports are written to the private directory and deleted after the scan, unless `--keep-raw DIR` [keeps a copy](#keeping-raw-engine-reports). |
| Limits | `--engine-timeout` (default 900 seconds) is one deadline for all of an engine's commands, including ShellCheck batches. Expiry kills the process tree. On POSIX, CPU time, core dumps (0) and file size (4 GiB) are also limited. |

`crab-risk-scan engines` lists each engine with its pinned version, resolved path, detected version and status (`ok`, `version_mismatch`, `not_installed`). `--json` prints the same records. Check the detected versions on the offline host: a successful version probe during `scan` does not enforce the lock against other executables discovered on `PATH`. `--engine-manifest FILE` verifies the recorded engines instead of searching. Statuses are then also `not_in_manifest`, `integrity_failed`, `manifest_outdated` or `version_unknown`, and a recorded engine that fails makes the command exit 2. Under a `managed` or `strict` [engine policy](#engine-discovery-policy) (`--engine-policy FILE`), only approved installations are probed, and an engine that is found but refused (`engine_location_unapproved`, `engine_link_escapes`, `engine_unprotected`, `version_not_approved`, and with a manifest `version_mismatch`) makes the command exit 2.

### PowerShell inputs

The engine and the standalone exporter use literal paths, including brackets in directory and file names. They skip symbolic links, junctions, other reparse points and the `.git`, `.hg` and `.svn` directories. On Unix, PowerShell can interpret a backslash in a name as a path separator. The exporter refuses such a directory or PowerShell file to avoid selecting a different path.

The engine selects [eight rules](detection-rules.md#psscriptanalyzer-1240--powershell-psscriptanalyzer). The standalone command below defaults to `PSAvoidUsingPlainTextForPassword`. To select more rules, pass a comma-separated list with `-Rules`. Both modes include diagnostics suppressed by a script's `SuppressMessageAttribute`. CRAB evaluates them like any other finding, so use a reviewed CRAB exception to accept one. Saved JSON can only supply the diagnostics its producer exported.

### PowerShell execution policy

CRAB does not override the PowerShell execution policy. On Windows, the host policy decides whether `pwsh` may run the packaged exporter, as for any other script. The run keeps the policy scopes of the account that starts CRAB:

| Scope | How the isolated run sees it |
|---|---|
| Group Policy (`MachinePolicy`, `UserPolicy`) and `LocalMachine` | Read by `pwsh` from the registry and its installation folder, as usual |
| `Process` | `PSExecutionPolicyPreference` from CRAB's environment is passed on unchanged. `Set-ExecutionPolicy -Scope Process` sets it for programs that the PowerShell session starts. |
| `CurrentUser` | The private `USERPROFILE` hides the operator's `Documents\PowerShell\powershell.config.json`. CRAB copies its `Microsoft.PowerShell:ExecutionPolicy` and `PowerShellPolicies.ScriptExecution` entries unchanged into the private profile. `pwsh` validates them and applies its usual precedence. |

If PowerShell refuses to run the exporter, the input is `failed` with reason `execution_policy`. The scan reports no PSScriptAnalyzer findings and exits 2. CRAB discards PowerShell's error output, so the diagnostic contains no source or paths. The reason is listed in JSON `imports[].reason`, in the `ci` summary and in the Markdown, HTML and DOCX coverage tables. SARIF marks the invocation as unsuccessful. If an existing `CurrentUser` configuration cannot be used, the input fails with `execution_policy_unreadable` before PowerShell runs. That happens when the file is unreadable, larger than 1 MiB or not a plain JSON object, when the Documents folder lies inside the scanned directory, or when CRAB cannot write the private copy. Other engines still run and their findings are kept. Execution policies are not enforced outside Windows.

Check the policy with `pwsh -NoProfile -Command 'Get-ExecutionPolicy -List'` under the account that runs CRAB. PowerShell 7 defaults to `RemoteSigned` on Windows, which runs the locally installed exporter. Group Policy or an administrator can set a stricter policy. These options leave the machine-wide policy unchanged:

- **Process scope.** Run `Set-ExecutionPolicy -Scope Process RemoteSigned`, or set `PSExecutionPolicyPreference=RemoteSigned`, only in the shell or CI job that starts CRAB. Group Policy still takes precedence.
- **CurrentUser scope.** As the dedicated scanner account, run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` in PowerShell 7.
- **Unblock a verified installation.** `RemoteSigned` treats files with the Mark of the Web as remote. Examples are files extracted from a downloaded archive. Verify the CRAB package, then run `Unblock-File` on the installed `engines/psscriptanalyzer.ps1`.
- **Signing.** Under `AllSigned`, sign the installed exporter with a code-signing certificate that the host trusts, and sign it again after each CRAB upgrade. The publisher of the PSScriptAnalyzer module's signed files must also be trusted. `pwsh` runs non-interactively and cannot prompt. If the module itself is refused, the input fails with `exit_status`.
- **Scanner image.** Run the Linux scanner image with PowerShell installed. The published image sets `INSTALL_PWSH=true`; set it when building locally ([CI guide](ci.md)).

## Offline image discovery and archive scanning

Run these commands from a trusted directory with CRAB installed. Put the exports, cache and output outside the checkout. Install the Compose extra to read service definitions. Stage the pinned Trivy database and Syft before going offline.

```sh
# Inventory references without requiring the referenced images.
crab-risk-scan scan ./checkout --engines none --output inventory.json

# Require local matches for every reference. Repeat --image-archive for separate exports.
crab-risk-scan ci ./checkout --offline --engines trivy-image --discover-images \
  --image-archive ./base.oci.tar --image-archive ./service.tar --output-dir results

# Check one OCI directory and emit the image inventory as sbom.cdx.json.
crab-risk-scan scan ./checkout --offline --engines trivy-image \
  --image-archive ./layout --image-sbom --output-dir image-results

# Scan every Linux platform of a multi-platform OCI export or Docker manifest list.
crab-risk-scan ci ./checkout --offline --engines trivy-image \
  --image-archive ./app.oci.tar --image-platform all --output-dir platform-results

# Emit one CycloneDX and one SPDX inventory per image as sbom-image-<digest>.cdx.json and .spdx.json.
crab-risk-scan scan ./checkout --offline --engines trivy-image --image-archive ./a.tar --image-archive ./b.tar \
  --image-sbom --image-sbom-format spdx-json --output-dir image-results
```

Both commands record `image_targets` in JSON when they find references. Each row records the file, line and zero-based stage or Compose service for every occurrence. Discovery handles global literal Dockerfile ARG defaults, FROM, external COPY --from and Compose image values with simple defaults. It ignores scratch bases and local stages. It never executes builds, reads ambient variables or pulls images. Supply additional images explicitly if a heredoc, override or dynamic expression prevents static resolution.

| Target status | Interpretation |
|---|---|
| `matched` | A single local image matched the manifest digest or declared tag and requested platform. Check the separate capability results. |
| `unavailable` | No supplied export matched the reference and platform. |
| `unresolved` | CRAB could not determine a literal reference or platform. |
| `ambiguous` | More than one image matched, or a reference without a platform names an image index with a Linux entry that was not scanned. Select the intended platform or supply only the relevant export. |

By default, missing image inputs do not fail a source-only scan. With `--discover-images`, any unmatched target gives exit 2, even when findings also exist. Compose files require PyYAML in this mode; an archive match is not proof of package scanning. A tag match uses local metadata and cannot establish what a registry would serve now. Pin a manifest digest when that distinction matters.

### Accepted inputs and identity

Use an uncompressed OCI layout tar, a local OCI layout directory, or an uncompressed Docker save tar. Without `--image-platform`, each input is one image: for multiple direct manifests or Docker entries, pass one archive with `--image-select sha256:…` using the full OCI manifest digest or Docker configuration digest. A Docker configuration ID cannot satisfy a manifest pin. Without `--image-platform`, a multi-platform index is `image_archive_unsupported`; see [multi-platform image indexes](#multi-platform-image-indexes-86). Zstd layers and unsupported platforms produce incomplete coverage. Image scans are deduplicated by digest and platform.

CRAB validates metadata, stored blob digests where available and decoded layer DiffIDs. Only selected bytes enter a private Docker archive for engine use. Regular and gzip layers are supported. CRAB rejects unsafe paths, archive links and special files. A layer is copied only up to the size its descriptor or tar entry declared; a blob that changed size since validation is rejected before the excess is written. A file or layout blob replaced between its checks and its opening is rejected. Each layer's tar headers are also checked before the layer is passed on: names with `..` or empty components, entries below a symlink or other non-directory, duplicate entries, hard links to anything but an earlier file of the same layer, and data after the end marker make the input `image_archive_invalid`; other entry types are `image_archive_unsupported`. Limits are 16 inputs, 4,096 source occurrences, 8,192 outer tar members, 1 MiB per metadata document, 256 layers, 1,000,000 layer entries per image, 64 KiB of PAX or GNU long-name data per entry, 4,096-character entry names, and 8 GiB each for the outer tar, cumulative stored layers and decoded layers per image. With `--image-platform`, an index may list 64 entries and a scan verifies at most 16 images in total. Every image keeps the per-image limits, but all images of one input together may read at most 16 GiB of stored layers, 16 GiB of decoded layers and 2,000,000 layer entries, even when they share layer blobs; children past that total are `failed` with `image_platform_limit`. Allow temporary disk space for the private archive and largest layer; with several platforms, one private archive exists at a time.

### Multi-platform image indexes (#86)

`--image-platform OS/ARCH[/VARIANT]` (repeatable, at most 16 values) or `--image-platform all` scans the platforms of an OCI image index or Docker manifest list in each `--image-archive`. Each part is 1 to 32 lowercase letters, digits, `_`, `.` or `-`. There is no default: CRAB never reads the scanner host's operating system or architecture to choose a platform, and it does not alias `aarch64`, `x86_64` or `armhf`.

- **Which index.** Without `--image-select`, a root `index.json` that holds exactly one index (an OCI index or a Docker manifest list) is expanded, and a root whose entries are all manifests treats those entries as the platforms. Any other root is `image_archive_unsupported`. `--image-select sha256:…` names one root entry: an index is expanded and a manifest is the only candidate. Without `--image-platform`, `--image-select` accepts only a manifest or Docker configuration digest, and an index digest is `image_archive_unsupported`. Root entries with the same digest are merged and keep every name. Only one nested level is read: an index inside the index is `unsupported` (`image_index_nested`). A Docker save tar is matched against the platform of its one entry, and `--image-select` still chooses among several entries.
- **Matching.** OS and architecture must be equal. A request without a variant matches every variant; a request with a variant must match it exactly, except that `arm64` and `arm64/v8` are the same platform. A request that matches no entry is `unavailable`. A request that matches more than one, for example `linux/arm` over `arm/v6` and `arm/v7`, is `ambiguous` and scans none of them. A child that several requests select is scanned once, for the first request. The platform comes from the index descriptor and must agree with the child's configuration; when the descriptor has none, CRAB reads the child's configuration.
- **`all`** selects every Linux entry. Entries for other operating systems are listed as `skipped` with `image_platform_unsupported`. An input where `all` selects nothing and no entry is otherwise incomplete (an empty index, or only non-Linux or attestation entries) adds a request entry with platform `all`, status `unavailable` and `image_platform_unavailable`, so it exits 2 rather than passing with no image scanned. Naming one explicitly, for example `windows/amd64`, is `unsupported` and leaves coverage incomplete. `all` cannot be combined with other values.
- **Per archive.** Requests apply to each archive separately. Passing `amd64.tar` and `arm64.tar` with `--image-platform linux/amd64 --image-platform linux/arm64` reports the other platform as `unavailable` for each archive and exits 2. Scan single-platform archives without the flag instead.
- **Attestations.** An entry whose platform is `unknown/unknown` and whose `vnd.docker.reference.type` annotation is `attestation-manifest` is listed as `skipped` with `attestation`. This holds when the descriptor also carries `artifactType`, `urls` or `data`, which make any other entry `unsupported`. The annotation is archive metadata like the rest of the export; CRAB trusts it only for entries that cannot run.
- **One image at a time.** Each selected child is verified and exported to its own private archive, Trivy runs on it, and the export is removed before the next child is read. Every child becomes its own `image_archives` row, so findings, fingerprints, exceptions and triage groups keep the child digest: the same advisory in two platforms is two findings.
- **Single-platform options.** `--base-image` needs exactly one requested platform. `--image-sbom` with several platforms or `all` makes [one SBOM per scanned image](#per-image-sbom-inventories-87), and each row records the `index_digest`. A baseline comparison with `--new-since` stays unverified when a report has more than one image row, so compare one platform per run. Image references in Dockerfiles and Compose files that name the index digest resolve to the child of their `--platform`. Without a platform, a reference to the index digest or to a tag of the index is `matched` only when exactly one child was scanned and every other entry is a non-Linux platform or an attestation; it is `ambiguous` when several children were scanned or when a Linux or unidentified entry was not scanned (not requested, missing, unsupported or failed), because the reference may run that entry on another host. A reference to the child's own manifest digest is unaffected.

### Reading image coverage

`image_archives` records the input ordinal, identity kind, digest, platform and capability results for each distinct image, or a reason for a rejected input. With `--image-platform`, a row also records the `index_digest` it was selected from (absent for direct manifests and Docker save entries). An input whose platforms were all missing, skipped or failed has no row, and a child selected from two inputs keeps the first row. The configuration check runs with `--engines none`. Select `--engines trivy-image` to require package scanning. Trivy receives `--input` and offline flags, and its reported ImageID must match the verified configuration. The original `--image REF` option still requests a separate reference scan.

With `--image-platform`, the top-level `image_platforms` array has one entry per index entry, in index order, followed by one entry per request that selected nothing. Each entry records `input`, `platform` (`os/arch[/variant]`, or `unknown` when it cannot be read), `status` and, where known, `requested`, `image_digest` (the child descriptor digest, also for missing and failed children) and `index_digest`. Every status except `scanned` has a `reason`.

| Status | Reasons | Coverage |
|---|---|---|
| `scanned` | none | The child has its own `image_archives` row |
| `skipped` | `not_requested`, `attestation`, or `image_platform_unsupported` for a non-Linux entry under `all` | Complete |
| `missing` | `image_platform_missing`: the child's manifest, configuration or a layer is absent from the export | Incomplete, exit 2 |
| `unknown` | `image_platform_unknown`: the entry's platform cannot be read, so CRAB cannot tell whether it was requested | Incomplete, exit 2 |
| `unsupported` | `image_platform_unsupported` for an explicitly requested non-Linux platform; `image_index_nested`; `image_archive_unsupported` for an entry that is not an image manifest or has `urls`, `data` or `artifactType` | Incomplete, exit 2 |
| `unavailable` | `image_platform_unavailable`: a request matched no entry, or `all` found no Linux entry | Incomplete, exit 2 |
| `ambiguous` | `image_platform_ambiguous`: a request matched several entries | Incomplete, exit 2 |
| `failed` | `image_platform_limit` for the 16-image or per-input total limit, or the `image_archive_*` reason of a child that failed verification | Incomplete, exit 2 |

Incomplete entries add their reason to `container_coverage.image-config` and a `crab` error with that reason, once per input. The error has no `input`, because `errors[].input` is a position in `imports[]`; the archive ordinal is in `image_platforms[].input`. An entry whose platform cannot be determined is always incomplete, because it may be the requested one. An entry whose descriptor names a platform that was not requested is `skipped` even when its content is absent from the export, as in an export that keeps the whole index but only some platforms' content; requesting it gives `missing`.

`image_platform_unsupported` is reused with a different effect. Without `--image-platform`, a non-Linux image still gets a row with configuration `image_platform_unsupported` and Trivy is skipped. With it, a non-Linux child is never exported and gets no row. An input that cannot be read at all keeps the failed `image_archives` row with its `image_archive_*` reason.

The CI summary adds `Image platforms: N scanned, M skipped, K incomplete` and one line per entry: `Image platform PLATFORM (input N): scanned DIGEST of index DIGEST; findings X` or `Image platform PLATFORM (input N): STATUS (REASON)`, where X counts the unsuppressed findings of that child. The technical Markdown report adds an Image platforms table after Coverage. HTML, DOCX, SARIF and CSV do not list platforms; join a finding's `image_digest` to `image_archives[].platform`. Index annotations, `os.version` and `os.features` are never copied into a report.

With one archive and at most one platform, `--image-sbom` scopes Syft and package links to that image, and `--output-dir` writes `sbom.cdx.json`. Image configuration labels, which Syft copies into CycloneDX metadata as `syft:image:labels:*` properties, are removed like tags. Ordinary `--sbom` still inventories the checkout. Image secret coverage appears as `unsupported` unless `--image-secrets` is passed; see [offline image secret review](#offline-image-secret-review-76). Repository Gitleaks findings provide no evidence about image layers.

### Per-image SBOM inventories (#87)

`--image-sbom` generates one SBOM per scanned image when a single image cannot be assumed: with more than one `--image-archive`, with several `--image-platform` values or `--image-platform all`, or with `--image-sbom-format FORMAT` (repeatable, `cyclonedx-json` or `spdx-json`; CycloneDX is always generated). One archive and at most one platform without `--image-sbom-format` keeps the single-image SBOM described above, unchanged. `--sbom` and `--inventory` stay exclusive with `--image-sbom`, so a checkout inventory and image inventories need two runs.

- **One Syft run per image.** Syft runs once for each distinct image (deduplicated by digest and platform, as for Trivy), against that image's private export, which is removed right after the run. The same OCI layout passed as a tar and as a directory is one image. An OCI export and a `docker save` of the same image are two images, with identity `manifest` and `config`: their rows share a `config_digest` and are never merged. `syft version` is probed once per scan.
- **`image_inventories`.** The JSON report gets one row per image, in scan order: `input` (the archive ordinal), `image_digest`, `config_digest`, `identity`, `platform`, `index_digest` when the image was selected from an index with `--image-platform`, and `status`. A `complete` row adds `tool` (`syft` and the probed version, or `null` when the probe gave none), `exports` (the `format`, file `name` and `sha256` of each generated document), `format`, `spec_version`, `components`, `correlation` and `ambiguous_findings`. A `failed` or `skipped` row has a `reason`. The matching `image_archives[].sbom` is `complete`, `failed` or `skipped`. There is no top-level `inventory` in this mode.
- **Files.** The documents are written as `sbom-image-<hex>.cdx.json` and `sbom-image-<hex>.spdx.json`, where `<hex>` is the image digest without `sha256:`, by `scan --output-dir` and by `ci`. `--output` cannot name an SBOM file in this mode, and without `--output-dir` no SBOM file is written. `exports[].sha256` identifies the bytes produced by this run: Syft serial numbers and timestamps change between runs of the same image, so compare `components`, not `exports`, across reports. Image labels (`syft:image:labels:*`) are removed as in the single-image SBOM.
- **Failures.** Each failed row adds a `syft` error with its reason once per scan, and the scan exits 2; the archive ordinal is in `image_inventories[].input`, because `errors[].input` names an `imports[]` position. A Syft that is not installed or that the [engine manifest](#engine-integrity-manifest) refuses, including during the version probe or between two images, is resolved once and fails every remaining row with the same `sbom_*` reason; Trivy findings are kept.

| Status | Reason | Meaning |
|---|---|---|
| `complete` | none | The CycloneDX document was parsed and linked |
| `failed` | `sbom_not_installed`, `sbom_invalid_engine_path`, `sbom_integrity_failed`, `sbom_not_in_manifest`, `sbom_manifest_outdated`, `sbom_timeout`, `sbom_failed`, `sbom_size_limit`, `sbom_invalid` | Syft was unavailable, refused or did not produce valid documents; each document may be at most 32 MiB |
| `failed` | `image_sbom_total_limit` | The documents of this image would exceed 256 MiB of serialized SBOMs for the scan |
| `failed` | `image_inventory_limit` | The image would exceed 200,000 components across the scan |
| `failed` | `image_inventory_invalid` | The CycloneDX document could not be read as an inventory |
| `skipped` | `image_platform_unsupported` | A non-Linux image without `--image-platform`; Syft does not run and no `syft` error is added, because the configuration error is already recorded |

The CI summary adds one line per row without component names: `Image inventory DIGEST (PLATFORM): complete; syft VERSION; N components, M with findings, K ambiguous findings`, with `unknown` for a version the probe did not give, or `Image inventory DIGEST (PLATFORM): STATUS (REASON)`.

A scan has at most 16 image rows, like `image_archives`; an image beyond that limit gets `image_archives[].sbom` `failed` and the error `image_inventory_count_limit`. How findings and licenses are linked to components is described in [image inventories](reporting.md#image-inventories). To see which images and platforms contain an affected package release, run `crab-risk-scan remediation report.json --images` on the saved report ([image packages](reporting.md#image-packages)).

## Installing engines

`crab-risk-scan engines install --dest DIR [--engine NAME ...] [--platform PLATFORM] [--manifest FILE [--pwsh PATH]] [--network-policy FILE ...]` reads [`engines.lock.json`](../crab_risk_scan/engines.lock.json). `--manifest` records the result for strict mode; see [engine integrity manifest](#engine-integrity-manifest). Under a [network policy](network.md#enforcement), every download and redirect must be allowed for `engines`, and the pip engines need `engine_network: allow`. Archives may hold at most 100,000 members and 4 GiB of expanded data. DIR may itself be reached through a link, but `bin`, `venvs`, `modules` and the folders below them that the installer writes or replaces may not be links, junctions or other reparse points: the install fails before it writes, so a reinstall cannot remove or write a folder outside DIR. A previous `venvs/<engine>` or module version folder is renamed into a private `.crab-old-*` folder beside it before it is removed, and a new module version is staged beside its final folder, so both renames stay on one file system when `venvs` or `modules` is a separate mount.

| Install type | Engines | Result |
|---|---|---|
| download | opengrep, gitleaks, shellcheck, trivy, osv-scanner, syft | Release asset downloaded with urllib and checked against the locked SHA-256 before use. Archives are extracted member by member. Absolute paths, `..`, drive letters and links are rejected. Executables go to `DIR/bin`. |
| pip | bandit, checkov | A venv per engine in `DIR/venvs/<engine>` with a shim in `DIR/bin`. Packages come from the hash-locked requirement file named in the lock file ([`engines/`](../crab_risk_scan/engines)), installed with `--require-hashes --no-deps --only-binary :all:`. `python -I` and a private working directory keep the current directory off `sys.path`. Shims are a `#!/bin/sh` exec script on POSIX and a console launcher on Windows. |
| module | psscriptanalyzer | Nupkg verified and extracted to `DIR/modules/PSScriptAnalyzer/1.24.0`. The version probe and scan use the same absolute manifest. CRAB checks the configured installation, then standard user and system module directories for the pinned version. It ignores inherited `PSModulePath`. PowerShell 7 (`pwsh`) must be installed separately. |

Platforms: `linux-x86_64`, `linux-aarch64`, `darwin-x86_64`, `darwin-arm64`, `windows-x86_64`. Digests come from the GitHub release asset `digest` metadata. The PSScriptAnalyzer nupkg has no GitHub digest. Its SHA-256 was recorded after the file matched the PowerShell Gallery SHA-512 package hash.

Bandit 1.9.4 replaced 1.8.6 because some checks on Python 3.14 silently lost findings in 1.8.6. A zero exit status alone is not evidence that an engine produced the expected findings; keep positive fixtures when updating the lock.

Pip engine requirement files select exact wheel versions and allowed SHA-256 hashes. Hash validation does not check whether the wheels' dependency declarations agree, so release qualification runs `pip check` in each engine environment of the scanner image. To update Bandit, change its `version` and `package` in the lock file, then regenerate its file from a one-line input holding the package pin:

```sh
uv pip compile --universal --generate-hashes --python-version 3.11 --only-binary :all: --no-header bandit.in \
  -o crab_risk_scan/engines/bandit-requirements.txt
```

Checkov installation requires Python 3.11.5 or newer. Install CRAB under a supported interpreter to use this engine. Other engines retain their existing Python requirements.

Checkov is installed as the downstream build `3.2.495+crab.1`: upstream 3.2.495 declares `asteval==1.0.6`, while the lock carries the asteval 1.0.9 security update. `engines install` downloads the upstream wheel named by `upstream_wheel` in the lock, checks its SHA-256 and rebuilds it with [`checkov_wheel.py`](../crab_risk_scan/checkov_wheel.py): the new version in `checkov/version.py` and the wheel metadata, the `asteval==1.0.9` requirement and a regenerated wheel record. Pip then installs it like any other locked wheel, so the rebuilt bytes must match the hash in `checkov-requirements.txt`. Detection rules are upstream 3.2.495's. To move to another Checkov release, update `version`, `package` and `upstream_wheel` (URL and SHA-256) in the lock and, in `checkov_wheel.py`, `VERSION`, the upstream name and version it renames and the dependency pins it replaces; drop the downstream build once upstream's declared dependencies agree with the lock. Write the rebuilt wheel to a directory with `checkov_wheel.prepare(UPSTREAM_WHEEL, DIR)` and compile a one-line input holding the new `checkov==` pin against it, because PyPI cannot serve a local version:

```sh
uv pip compile --universal --generate-hashes --python-version 3.11.5 --only-binary :all: --no-header --find-links DIR \
  checkov.in -o crab_risk_scan/engines/checkov-requirements.txt
```

## Engine integrity manifest

Download checksums prove what CRAB fetched, not what is on disk when a scan starts. An engine integrity manifest records the files that the installer wrote. In strict mode CRAB verifies an engine against that record before every launch, and never falls back to another executable.

```sh
crab-risk-scan engines install --dest /opt/crab/engines --manifest /etc/crab-risk-scan/engines-manifest.json \
  [--pwsh /opt/microsoft/powershell/7/pwsh]
crab-risk-scan engines --engine-manifest /etc/crab-risk-scan/engines-manifest.json   # verify; exit 2 on a failure
crab-risk-scan scan DIR --engine-manifest /etc/crab-risk-scan/engines-manifest.json
```

| Install type | Recorded with SHA-256 and size |
|---|---|
| download | The executable and its extracted sidecar files in `DIR/bin`, as the installer wrote them |
| pip | The launcher in `DIR/bin` and the complete virtual environment: packages, `.pth` files, compiled bytecode, scripts and `pyvenv.cfg`. Each interpreter link keeps its link text, and the base interpreter it ends at keeps its path and digest. On POSIX, that interpreter and every folder above it must belong to root or to you and must not be writable by others, so install pip engines with a Python that others cannot change (not, for example, from a tool cache that is writable by everyone). The environment stays private (POSIX mode 0700) until it is recorded. |
| module | The complete `DIR/modules/PSScriptAnalyzer/<version>` folder from the verified nupkg, and the complete PowerShell folder of the executable named by `--pwsh`. CRAB does not install PowerShell, so `--pwsh` records your choice of runtime. Without `--pwsh`, PSScriptAnalyzer is not recorded. |

The manifest is JSON (`"kind": "crab-engine-manifest"`, `"version": 1`) with the platform, the absolute installation folder, the complete listing of `DIR/bin` and, for each engine, its pinned version, a digest of its lock entry (and of its requirement lock for pip engines), its files and its folder trees. CRAB's code, not the manifest, decides which files and folders each install type must cover, so a manifest cannot leave out the venv that a launcher runs.

**Generation.** `--manifest` records a native installation only: `--platform` must match the host. Engines recorded earlier in the same manifest are kept only if they still match their record. CRAB verifies the complete result against the disk and then replaces the manifest atomically, with mode 0644 on POSIX whatever the umask. Like a report, the manifest path must not pass through a link or junction inside the working directory, its folder must already exist and an existing manifest must be a regular file; CRAB checks this before it downloads anything (see [output files and directories](reporting.md#output-files-and-directories)). If an installation fails, an earlier engine no longer matches, or `DIR/bin` holds a file that no recorded engine installed, the manifest is not written and the previous one stays in place. The manifest must not be inside `DIR/bin`, `DIR/venvs` or `DIR/modules`. On POSIX, the installation folder and every folder above it must belong to root or to you and must not be writable by others; sticky folders such as `/tmp` are allowed. The installer creates its own files and folders without group or other write access, whatever the umask.

**Strict mode.** Pass `--engine-manifest FILE` or set `CRAB_ENGINE_MANIFEST` for `scan`, `ci`, `sbom`, `engines`, `db update` and `worker`. CRAB loads the manifest before any probe. The manifest is refused if it is not a local regular file or not valid, if it was written for another platform, if it is inside the scanned directory or reached through a link, or, on POSIX, if it or a folder above it can be changed by another user. In `ci` a refused manifest exits 2 and `crab-run.json` records `scan_error: manifest_invalid`. Each version probe, Trivy database probe, scan command, Syft run and Trivy database update first verifies the complete record of its engine. Verification compares the listing first, so an unexpected file is never opened, then the contents. It also refuses links, extra hard links and an installation folder that overlaps the scanned directory. On POSIX, every recorded file and folder, including each file and folder inside a recorded tree and the PowerShell folder, must belong to root or to you and must not be writable by its group or by others. A base interpreter that a virtual environment links to, and every folder above it, must meet the same rule (sticky folders such as `/tmp` excepted). Folder protection is checked again at every verification, not only when the manifest is written or loaded: the installation folder, the PowerShell folder and every folder above them must still belong to root or to you and must not be writable by others (sticky folders such as `/tmp` excepted), and `DIR/bin`, the root of each recorded tree and every folder between it and the installation folder must still be real folders, not links or junctions, that only their owner can change. Every launch is verified again, so a change after a successful probe stops the next command. `--engine-path` and `sbom --syft` cannot be combined with a manifest, which names every executable.

| Situation | `--engines auto` | `all` or named engines |
|---|---|---|
| Engine not recorded in the manifest | skipped, `not_in_manifest` | failed, `not_in_manifest` |
| Missing, changed, linked or unexpected file, a recorded file or folder or a linked base interpreter that others can change, or an installation, bin, tree or PowerShell folder that is linked or that others can change | failed, `integrity_failed` | failed, `integrity_failed` |
| Recorded for another lock entry (CRAB upgraded, engines not) | failed, `manifest_outdated` | failed, `manifest_outdated` |
| Record that does not cover the required files | failed, `manifest_invalid` | failed, `manifest_invalid` |
| Verified engine whose version probe fails | failed, `version_unknown` | failed, `version_unknown` |

A refused Syft adds the error `sbom_integrity_failed`, `sbom_not_in_manifest` or `sbom_manifest_outdated` (with per-image SBOMs, every remaining image row fails with that reason). The report itself is still written, any earlier SBOM file stays unchanged and the scan exits 2. Each refusal prints one line on stderr that names the engine, the component (executable, virtual environment, module, PowerShell runtime or engine folder) and the remedy. It never prints file names, link targets or manifest values, which can carry attacker-chosen text. Verification is bounded: 200,000 entries, a depth of 64 and 8 GiB hashed per engine.

**Protecting the manifest.** The manifest protects the installation only as well as the manifest itself is protected. Keep it owned by root or Administrators and read-only for the scanning account. Keep it outside every checkout and outside writable CI workspaces, and do not regenerate it in a scan job. Record its SHA-256 with your release or change evidence. On Windows, CRAB does not check ACLs: restrict the manifest, the installation and the PowerShell folder yourself.

**Refreshing.** Rerun `engines install --manifest FILE` on the staging host after upgrading CRAB (changed lock entries show as `manifest_outdated`), the Python that ran the install (pip engines record their base interpreter), or PowerShell. Transfer the installation and the manifest together to the same absolute paths, then run `crab-risk-scan engines --engine-manifest FILE` on the target host.

**Limits.** The trusted base is CRAB's own package, the Python interpreter and its standard library, the operating system, and `/bin/sh`, which runs the POSIX pip launchers. Verification detects changes made before each launch, including files and folders that others gained write access to after installation. Rechecking folder protection narrows the window between the check and the launch but does not close it: the two are not atomic, so an account that can change the installation can still replace a file in between, and nothing stops a writer that changes files while an engine runs. A Checkov or PowerShell verification hashes hundreds of megabytes before each launch. `--mojo-grammar` loads an operator-supplied parser library outside this guarantee unless an [engine discovery policy](#engine-discovery-policy) pins its digest. Approved installation roots, pinned manifests and approved versions come from the [engine discovery policy](#engine-discovery-policy).

## Engine discovery policy

An engine discovery policy decides where external engines may come from, which versions may run and which Mojo grammar libraries CRAB may load. Without a policy file nothing changes. The policy applies to `scan`, `ci`, `sbom`, `engines`, `db update` and every worker scan, before any version probe, scan command, Syft run or database update.

```json
{"version": 1, "discovery": "managed", "roots": ["/opt/crab/engines", "/usr"],
 "versions": {"trivy": ["0.76.2"], "syft": ["1.32.0"]},
 "mojo_grammar": ["<sha256 hex>"]}
```

```json
{"version": 1, "discovery": "strict", "roots": ["/opt/crab/engines", "/opt/microsoft/powershell/7"],
 "manifest": "/etc/crab-risk-scan/engines-manifest.json"}
```

| Key | Meaning |
|---|---|
| `version` | `1` |
| `discovery` | `auto`: today's discovery. `managed`: only approved installations under `roots`. `strict`: `managed` plus the verified [engine manifest](#engine-integrity-manifest) for every engine. Required. |
| `roots` | `managed` and `strict` only, required: at most 64 absolute, normalized local folders that are not links, junctions or aliases themselves. `[]` approves nothing, so no external engine runs on this host. |
| `versions` | `managed` and `strict` only. Omitted: no restriction (strict still runs only the pinned version). Present: only the listed tools and versions run; `{}` approves no tool and `"trivy": []` blocks Trivy. Keys are tool names (`osv-scanner`, not `osv`). |
| `manifest` | `strict` only: absolute path of the engine manifest every strict scan uses. |
| `mojo_grammar` | `managed` and `strict` only: approved SHA-256 digests (lowercase hex) of `--mojo-grammar` libraries. |

Policy files follow [`engine-policy-v1.schema.json`](../crab_risk_scan/schemas/engine-policy-v1.schema.json) and are strict JSON of at most 64 KiB: unknown keys, duplicate keys and non-finite numbers are refused. Errors name the source (`system engine policy`, `CRAB_ENGINE_POLICY`, `--engine-policy N`) and a fixed problem, never a path or file content.

**Sources and precedence.** Every policy that is loaded applies; later sources can only narrow.

| Source | Role |
|---|---|
| `/etc/crab-risk-scan/engine-policy.json`; Windows `%ProgramData%\crab-risk-scan\engine-policy.json` (known-folder API, not the environment) | The operator's policy, opened like the [system network policy](network.md): on POSIX every folder on its path and the file must belong to root or to you and must not be writable by others; on Windows no link, junction or reparse point on its path. Missing means none; an unreadable or invalid file exits 2. |
| `CRAB_ENGINE_POLICY` (one absolute path), `--engine-policy FILE` (repeatable) on `scan`, `ci`, `sbom`, `engines`, `db update` and `worker` | Narrow only. Refused (exit 2) inside the scanned directory and, for `ci`, inside the CI workspace. Network and device paths are refused before any access. |
| Effective policy | The strictest mode wins (`auto` < `managed` < `strict`). A location is approved only inside a root of every policy that lists roots, a version only if every policy that lists `versions` approves it, a grammar only if every policy that lists `mojo_grammar` lists its digest. Policies that name `manifest` must name the same file. |
| `--engine-manifest`, `CRAB_ENGINE_MANIFEST` | Without a policy or under `auto`: unchanged. Under `managed` or `strict` with a policy `manifest`: absent or the same file, else exit 2. Without a policy `manifest`: used as before, and its installation and PowerShell folders must be approved. `strict` without a manifest from any source exits 2 before discovery (`strict engine policy requires an engine manifest`). |
| `--engine-path`, `sbom --syft` | `managed`: used only if approved; otherwise the engine is blocked, without falling back to a search. With a manifest: refused as before. |
| `CRAB_ENGINE_DIR`, `PATH` | `managed` and `strict`: ignored for discovery; an engine found only there is reported as `engine_location_unapproved` and never run. `auto`: unchanged. |
| Repository files, CI `args`, `CRAB_EXTRA_ARGS` | Can add narrowing policies or choose among approved installations, never widen. A workflow that the repository controls can still choose another image or leave out a mount: enforcement needs an operator-controlled image, runner or required workflow (see below). |

**Managed discovery.** CRAB searches the approved roots in policy order, system policy first: `ROOT/bin/<executable>` for each engine, `ROOT/bin/pwsh` or `ROOT/pwsh` for PowerShell (the archive layout), and the module only at `ROOT/modules/PSScriptAnalyzer/<pinned>/PSScriptAnalyzer.psd1`; the user's and the system's module folders are not searched. `engines install --dest ROOT` writes this layout. Every candidate is approved before it is chosen, so a refused candidate cannot hide a later approved one. Approval, repeated before every launch:

- the path is local, absolute and normalized, and lies inside a root of every policy with roots;
- Windows: no component of the path, the folders above the root included, is a link, junction or other reparse point, and the canonical path stays inside the root, so short (8.3) and case aliases cannot leave it;
- POSIX: a link is followed only when its target stays inside the same root (Homebrew-style `bin/x -> ../Cellar/x/...` works); the root and every folder above it belong to root or to you and are not writable by others (sticky folders excepted); every folder below the root and the file belong to root or to you and are not writable by group or others;
- the file is a regular executable (`.exe` on Windows; `.psd1` for the module). A pip engine's `ROOT/venvs/<engine>` folder, when present, must be approved too.

The engine child's `PATH` is the approved roots' `bin` folders followed by `/bin:/usr/bin` on POSIX, or `%SystemRoot%\System32` and `%SystemRoot%` on Windows.

**Versions.** `managed`: the probe runs only an approved executable; a probed version that a `versions` policy does not approve fails the engine with `version_not_approved`, and the scan command never starts. With a manifest (`strict`, or `managed` with a manifest): before any probe, the record's version must be the pinned version (`manifest_invalid` otherwise) and a `versions` policy must approve it (`version_not_approved`, nothing runs); after the probe, the probed version must be the pinned version (`version_mismatch`). Without a policy, #92's behaviour is unchanged.

**Mojo grammar.** Under `managed` or `strict`, `--mojo-grammar` is refused (exit 2) unless the policy lists approved digests, also with `--engines none`. CRAB reads the library once (local regular file, at most 64 MiB), checks its SHA-256 and loads a copy of the checked bytes from a new private folder; it never loads the operator's path. On Windows the loaded copy stays in that private temporary folder until the next cleanup.

**Status and exit codes** (policy `managed` or `strict`):

| Situation | `--engines auto` | `all` or named engines |
|---|---|---|
| No matching files | skipped, `not_applicable` | skipped, `not_applicable` |
| No candidate in the roots or elsewhere | skipped, `not_installed` | failed, `not_installed`, exit 2 |
| Candidate only outside the roots (`--engine-path`, `CRAB_ENGINE_DIR`, `PATH`) | skipped, `engine_location_unapproved` | failed, `engine_location_unapproved`, exit 2 |
| Candidate in a root that fails approval | failed, `engine_link_escapes` or `engine_unprotected`, exit 2 | failed, exit 2 |
| Approved executable selected, but its version cannot be read and `versions` or a manifest requires it | failed, `version_unknown`, exit 2 | failed, `version_unknown`, exit 2 |
| Version not approved, or probe differs from the pinned version | failed, `version_not_approved` or `version_mismatch`, exit 2 | failed, exit 2 |
| Strict: engine not in the manifest | skipped, `not_in_manifest` | failed, `not_in_manifest` |
| Strict: integrity failure | failed, as in [strict mode](#engine-integrity-manifest) | failed |

`--engines none` discovers no engines; only `--mojo-grammar` and Syft follow the policy. A blocked Syft (`--sbom`, `.cdx.json` or `.spdx.json` outputs, `--image-sbom`, the `sbom` command) adds the error `sbom_<reason>`, for example `sbom_engine_location_unapproved`; the report files are still written and the scan exits 2. Archive Trivy under `auto` is skipped for `engine_location_unapproved` like `not_installed`. `db update` exits 2 when Trivy is blocked. `ci --no-fail` still exits 2. In `ci`, an invalid or refused policy writes `crab-run.json` with `scan_error: engine_policy_invalid`, and an active policy adds the console line `Engine policy: managed` (or `auto`, `strict`). `engines install` stays a trusted staging operation and ignores the policy. Report schema 3 is unchanged: the new reasons are identifiers in existing fields.

**Trusted base and limits.** `managed` checks location and protection, not content; `strict` also verifies every file against the manifest, and approves the PowerShell runtime folder and the base interpreter of each virtual environment. The trusted base is the operating system, `/bin/sh` (POSIX pip launchers), CRAB's own package and interpreter, and, in `managed`, the base interpreter of a pip engine's virtual environment. Approval and launch are not atomic: on POSIX `engine_guard.py` starts the engine by path after the check, so an account that can change an installation can still swap a file in between. The strong guarantee needs installations owned by root or an administrator and read-only for the scanning account, including Windows ACLs, which CRAB does not inspect. A worker scan inherits the worker's environment, which belongs to the same operator.

**Where enforcement lives.** A repository can always run a different image or omit a mounted file, so put the policy where the repository cannot change it: an operator-controlled scanner image, a self-hosted runner, or a required workflow. For example:

```dockerfile
FROM ghcr.io/jarhu/crab-risk-scan:VERSION
USER root
# Record the image's engines, then bake a strict policy that every scan in this image follows.
RUN mkdir -p /etc/crab-risk-scan \
 && crab-risk-scan engines install --dest /opt/crab/engines --manifest /etc/crab-risk-scan/engines-manifest.json \
 && printf '%s\n' '{"version": 1, "discovery": "strict", "roots": ["/opt/crab/engines", "/usr"],' \
      ' "manifest": "/etc/crab-risk-scan/engines-manifest.json"}' > /etc/crab-risk-scan/engine-policy.json
USER 10001:10001
```

`/usr` is listed because the pip engines' virtual environments link to the image's Python under `/usr/local`. Check the result with `crab-risk-scan engines` in the image.

## Offline databases

Use a connected staging host for both engine installation and `crab-risk-scan db update [--cache-dir DIR] [--network-policy FILE ...] [DIRECTORY]`. Under a [network policy](network.md#enforcement), the OSV archives must be allowed for `databases`, and the Trivy update needs `engine_network: allow`. Engine pins do not pin database contents: record hashes of the prepared database files with the release evidence. The cache defaults to `CRAB_CACHE_DIR`, otherwise to the platform user cache folder (`%LOCALAPPDATA%\crab-risk-scan`, `~/Library/Caches/crab-risk-scan` or `$XDG_CACHE_HOME/crab-risk-scan`).

| Database | Location | Source |
|---|---|---|
| Trivy vulnerability and Java index | `CACHE/trivy/db`, `CACHE/trivy/java-db` | `trivy image --download-db-only` and `--download-java-db-only` |
| OSV per ecosystem | `CACHE/osv/osv-scalibr/<ecosystem>/all.zip` | `https://osv-vulnerabilities.storage.googleapis.com/<ecosystem>/all.zip` |

With DIRECTORY, OSV downloads only the ecosystems whose lockfiles are detected. Without it, the defaults are npm, PyPI, crates.io, Go, Maven, NuGet, RubyGems, Packagist, Pub and Hex. Transfer the entire cache to trusted storage outside the checkout. Select it on the offline host with `--cache-dir DIR` or `CRAB_CACHE_DIR`; an empty mount over a prepared image cache hides its data. The cache path, as spelled, may not pass through a link, junction or other reparse point inside the scanned directory, the CI workspace or the working directory (the [output path rules](reporting.md#output-files-and-directories)), and is resolved only after that check. `--cache-dir` and `db update` refuse such a path with exit 2; a `CRAB_CACHE_DIR` that does fails each engine that would run with `cache_inside_target`. An installed applicable engine that lacks its required offline database is `failed` with reason `database_missing`, not skipped even in `auto`.

`db update` does not provide advisory symbol metadata for [Python reachability evidence](reporting.md#dependency-reachability-python); supply that file separately with `--advisory-symbols`.

## Saved-report imports

Flags are repeatable and keep their command-line order. Imports have origin `report` and status `imported` unless the report exposes a problem. Keep report files outside the scanned directory.

Paths in imported reports are checked without touching the file system. An absolute path must lie inside the scanned directory, as given or fully resolved, and is turned into a relative path. UNC and device paths (`\\server\share`, `//server/share`, `\\?\`, `\\.\`) are rejected before any file access, because opening one makes Windows authenticate to the named host. NaN and Infinity constants in any JSON input are rejected.

| Flag | Expected producer output | Notes |
|---|---|---|
| `--bandit` | Bandit JSON with results and errors | Keeps test_id, confidence and byte extent |
| `--opengrep` | Opengrep native JSON with version, results and errors | Use the packaged pack (`crab-risk-scan rules`) or a trusted external pack |
| `--osv` | OSV-Scanner JSON with lockfile sources | Counts distinct lockfile paths with a versioned package. Use `--all-packages` to include clean sources. Other sources alongside lockfiles contribute no targets and cause rejection if they contain advisories. |
| `--trivy` | Trivy schema 2 filesystem JSON with language-package results (`ArtifactType` `filesystem`, or `repository` for a Git working tree) | Use `--scanners vuln --pkg-types library --include-dev-deps` |
| `--trivy-image` | Trivy schema 2 `container_image` JSON | Requires one manifest digest in `Metadata.RepoDigests` |
| `--gitleaks` | Gitleaks v8 JSON array | Secret values, matches and commit metadata are discarded |
| `--checkov` | Checkov JSON block or array of framework blocks | Imports failed checks and [coverage by framework](coverage.md#checkov-framework-coverage); parsing errors mark the input partial. Characters in `resource` outside letters, digits, spaces and `.:/@+[]"'=()-` become `_` (512 characters at most), e.g. GitHub Actions workflow names. A `file_line_range` starting at 0 is a file-level result without a line |
| `--shellcheck` | ShellCheck JSON array | Imports a security-relevant subset |
| `--psscriptanalyzer` | JSON from the packaged exporter | `pwsh -NoProfile -File "$(dirname "$(crab-risk-scan rules)")/engines/psscriptanalyzer.ps1" "$TARGET" ps.json -ModuleManifest "$TRUSTED_PSSA_MANIFEST"` |
| `--sarif` | SARIF 2.1.0 from any producer | Normalized into findings by rule ID, level and location |

A malformed or out-of-scope report produces an `invalid_report[.DETAIL]` error for that input and keeps results from the others. The import's `reason` is the same; see [reason identifiers](#reason-identifiers).

Imported findings are fingerprinted by the importing scan, like engine findings. When you import Gitleaks or other reports with credential findings, set `CRAB_CREDENTIAL_KEY` in the importing environment, or those findings get no credential identity and no exception suppresses them. See [policy, exceptions and gates](#policy-exceptions-and-gates).

To try a saved Opengrep 2.0.0 trace without installing the engine, import the captured two-file Python fixture:

```sh
crab-risk-scan scan tests/fixtures/opengrep-flow/target --engines none \
  --opengrep tests/fixtures/opengrep-flow/native.json --output report.json --output report.sarif
```

The default policy exits 1 for the finding. Compare its JSON `data_flow` with its SARIF `codeFlows`; neither contains the native trace's source snippets.

If a supplied trace is malformed, refers outside the checkout, or lacks a source or sink, CRAB keeps the primary finding without `data_flow` and marks the import partial (exit 2). A finding with no supplied trace is not an error.

## Run manifest

`--run-manifest run.json` lists reports produced elsewhere (schema: [run-manifest-v1](../crab_risk_scan/schemas/run-manifest-v1.schema.json)). Files are relative to the manifest folder. Status is complete, partial or failed. A failed producer can be listed without a file. Inputs from the manifest have origin `manifest`. A rejected manifest gives an `invalid_run_manifest[.DETAIL]` error. `--keep-raw` writes one for the engines it ran.

```json
{"version": 1, "revision": "example-commit", "reports": [
  {"producer": "bandit", "version": "1.9.4", "rule_pack": "bandit-default", "status": "complete", "file": "bandit.json"},
  {"producer": "opengrep", "version": "2.0.0", "rule_pack": "crab-opengrep-v1", "status": "complete", "file": "opengrep.json"}
]}
```

## Policy, exceptions and gates

| File | Schema | Purpose |
|---|---|---|
| `--policy` | [policy-v1](../crab_risk_scan/schemas/policy-v1.schema.json) | Severity threshold, gates (secrets, malicious, KEV, EPSS, licenses, counts), new-only mode, disabled rules, severity overrides, license allow and deny lists, [policy profile thresholds](profiles.md#thresholds) |
| `--exceptions` | [exceptions-v2](../crab_risk_scan/schemas/exceptions-v2.schema.json) | Per-fingerprint `accepted`, `false_positive` or `not_affected` status with reviewer, reason, optional expiry and ticket |
| `--epss`, `--kev` | Offline EPSS CSV (optionally gzip) and CISA KEV JSON | Enrichment that drives the `epss` and `kev` gates |
| `--new-since` | A previous schema-3 report of the same repository URL and target | Marks new, unchanged, fixed and unverified findings. A baseline without the scan's repository URL or target leaves every finding new ([trusted baselines](ci.md#trusted-baselines)) |

Credential findings (all `secrets` findings, Bandit B105, B106 and B107, and `crab/CRAB-BUILD-002`) match `--exceptions` and `--new-since` entries only when the scan, and for `--new-since` also the baseline scan, had a valid `CRAB_CREDENTIAL_KEY` (64 hex characters), the same key, and could read the exact flagged lines. Otherwise they stay open and count as new. If the baseline had a key and the scan has none or a different one, the baseline's credential findings are listed as fixed when both scans ran the producing engine with comparable coverage, although the credentials are still present. `gate` uses the identities already in the saved report. See [coverage](coverage.md).

`--fail-on LEVEL|none` overrides only the severity threshold, not the independent gates. By default every unsuppressed finding (including `kind: review`) fails. Set `include_review` to `false` to keep review findings visible but exclude them from gates. `crab-risk-scan gate REPORT.json [--policy ...]` re-evaluates a saved report. Exit status is 2 when the report has errors, 1 when the policy fails and 0 otherwise.

The optional policy `profiles` object sets thresholds for opt-in [policy profiles](profiles.md): `{"cis-docker-1.6.0": {"revision": 1, "findings": {"severity": "medium", "max": 0}, "insufficient_evidence": {"max": 0}, "controls": ["4.1", "5.4"]}}`. Each entry pins the installed mapping revision; another revision, an unknown profile or an unknown control is `invalid_policy` (exit 2). The limits count controls, not findings, and add the violations `profile:<id>:findings` and `profile:<id>:insufficient_evidence` (exit 1). They ignore `fail_on`, `new_only` and `include_review`, and the main gates ignore them. Suppressed findings never count; a disabled mapped rule makes its control `insufficient_evidence`. `--profile ID` evaluates a profile without a threshold; `gate` prints one line per evaluated profile on stderr and keeps the policy JSON on stdout.

### Credential identity

All `secrets` findings, Bandit B105, B106 and B107, and `crab/CRAB-BUILD-002` need a stable project key **and** readable, exact flagged lines to carry an exception. Generate 32 random bytes per project; store the 64 hexadecimal characters as `CRAB_CREDENTIAL_KEY` in the trusted scanner environment. Keep the key out of repositories, policy files and artifacts. The report carries `credential_identity: hmac-sha256-v1` when CRAB can establish identity, not the key or source line. A missing or malformed key or unreadable source leaves a tracking fingerprint: even a saved exception does not suppress it, and a new-only gate cannot treat it as unchanged.

Use the same key on every scanner producing comparable reports for that project. If the key changes, re-review exceptions and establish a new baseline. The earlier credential stays unverified when the same producer still reports credentials and key continuity is uncertain. See [the comparison limitation](https://github.com/jarhu/crab-risk-scan/issues/195) and [migration instructions](roadmap.md#upgrading-stored-scans-and-exceptions).

When `scan` or `gate` exits 2 because the report has errors, stderr gets `crab-risk-scan scan: incomplete: N errors` (or `gate:`) and one `  LOCATION: REASON` line per error, at most 20, then `  ... and K more`. LOCATION is the file path, `input N (PRODUCER)` or the producer. Control characters become `?` and each field is cut to 256 characters. Stdout is unchanged. `ci` adds the same lines to its summary.

## Reason identifiers

Error and coverage reasons have the form `BASE[.DETAIL][.line-N]`. BASE is the reason older releases emitted; match on the text before the first `.`, e.g. `reason == "invalid_report" or reason.startswith("invalid_report.")`. DETAIL is a fixed token from a closed list in CRAB's code, and N is a positive line number taken from the YAML or Python parser for a local file. Neither is ever copied from the input or from exception text. A cause without a mapped token keeps the bare BASE.

A rejected report gives `invalid_report.DETAIL` in `imports[].reason` and `errors[].reason`; a rejected run manifest gives `invalid_run_manifest.DETAIL`. Checkov `frameworks` rows of a rejected report keep the bare `invalid_report`.

| DETAIL | Cause |
|---|---|
| `json_syntax`, `json_encoding`, `non_standard_json_constant`, `nesting_limit` | Not JSON, not UTF-8/16/32 text, `NaN` or `Infinity`, or nested too deeply |
| `not_found`, `permission_denied`, `unreadable`, `not_regular_file`, `size_limit` | File missing, not permitted, otherwise unreadable, not a regular file, or over the size limit |
| `missing_field`, `unexpected_type`, `expected_array`, `expected_object` | A required key is missing or a value has the wrong shape |
| `invalid_identifier`, `invalid_text`, `invalid_number`, `invalid_position`, `invalid_span`, `invalid_columns`, `invalid_offset` | A value is malformed or out of range; a position is a line or column that is not a positive integer |
| `invalid_path`, `network_path`, `parent_traversal`, `path_outside_target` | A path is malformed, a UNC or device path, contains `..`, or leaves the target |
| `invalid_trace_path`, `incomplete_data_flow`, `invalid_data_flow_location`, `unsupported_trace_step`, `invalid_trace_endpoints`, `missing_trace_sink` | Malformed trace |
| `version_mismatch` | The declared producer version differs from the report's |
| `invalid_checkov_summary`, `invalid_checkov_framework`, `unexpected_checkov_framework`, `unexpected_unattributed_checks`, `invalid_dockerfile_resource`, `invalid_resource_address` | Checkov report rejected; `unexpected_checkov_framework` is a framework that was not selected |
| `unsupported_trivy_document`, `unexpected_archive_image_id`, `ambiguous_manifest_digest`, `expected_vulnerability_report`, `invalid_package_url`, `expected_osv_lockfile` | Trivy or OSV-Scanner report rejected |
| `unsupported_sarif_version`, `invalid_tool_component`, `invalid_rule_index`, `invalid_artifact_index`, `sarif_result_limit` | SARIF report rejected |
| `unsupported_manifest`, `invalid_producer_metadata`, `outside_manifest_folder`, `missing_report_file`, `snapshot_mismatch` | Run manifest version or keys unsupported, an invalid entry, a report outside the manifest folder, a missing file, or `--revision` differs |

A local file that a built-in check cannot parse gives an error, and a `container_coverage` or `parser_coverage` reason, named after the exception class: `SyntaxError.line-N` (also `IndentationError`, `TabError`) for Python; for SQL, `ValueError.sql_lexer_error` or `ValueError.sql_parser_error` as a `parser_coverage` reason, and with `--engines all` also as an error `ValueError.sql_parser_error.line-N` or `ValueError.sql_lexer_error.line-N` naming the file and the first line the PostgreSQL dialect cannot read (by default such a file is partial coverage, not an error, as for a missing parser; run with `--engines all` to list the files); `ValueError.mojo_syntax_unsupported` for Mojo (a missing grammar is skipped with `grammar_not_configured`); `ValueError.invalid_template_input` (a NUL byte) or `ValueError.unsupported_template_syntax` for Jinja; and `ImportError.missing_optional_parser` or `ModuleNotFoundError.missing_optional_parser` when an installed SQLFluff, tree-sitter or Jinja2 package fails to import (an absent one is skipped, as is an absent PyYAML with `parser_not_installed`; an installed PyYAML that fails to import gives `compose_parser_unavailable`). Other exceptions keep the bare class name. Compose reasons are listed with the [Compose checks](detection-rules.md#docker-and-compose). With `--dockerfile-build-checks`, a Dockerfile gives `dockerfile_build_unparsed.line-N` for an `ARG` or `ENV` with unbalanced quoting at line N, `dockerfile_build_heredoc_unterminated` for a heredoc without its terminator line, and `dockerfile_build_failed` if the check stopped unexpectedly; each is an error and a `container_coverage.dockerfile-build` reason ([build-input checks](detection-rules.md#docker-and-compose)).

## Outputs and SBOMs

`--output FILE` is repeatable, and the format follows the file name. `--output-dir DIR` writes `report.json`, `report.sarif`, `report.md`, `report.html` and `report.csv`, plus `sbom.cdx.json` with `--sbom` or a single-image `--image-sbom`, and `sbom-image-<digest>.cdx.json` and `.spdx.json` with [per-image `--image-sbom`](#per-image-sbom-inventories-87); SBOM `--output` files need a single image. Without either flag, `--format` (default json) goes to stdout. A `.cdx.json` or `.spdx.json` output triggers Syft. One Syft run emits every requested format, and the CycloneDX document becomes the report inventory. `crab-risk-scan report REPORT.json --output FILE` re-renders a saved report. `crab-risk-scan sbom DIRECTORY [--format cyclonedx-json|spdx-json]` writes one inventory.

## Pinch parsers

Install `python -m pip install '.[pinch]'` from the trusted scanner checkout. PostgreSQL parsing uses SQLFluff 4.2.0. For Mojo, pass the absolute path to a compiled trusted grammar with `--mojo-grammar`. CI builds commit `99fe918e69f087f910ef3b11eba31eb0d7e54edf` of HerringtonDarkholme/tree-sitter-mojo and uses py-tree-sitter 0.25.2. Keep the library outside the scanned snapshot. Malformed Mojo produces a scan error. SQL the PostgreSQL dialect cannot fully read yields partial coverage; it produces an error only with `--engines all`. A missing parser or grammar is recorded as skipped in `parser_coverage`, and fails the scan only with `--engines all`.

```sh
cc -O2 -fPIC -Isrc -c src/parser.c -o parser.o
c++ -O2 -fPIC -Isrc -c src/scanner.cc -o scanner.o
c++ -shared parser.o scanner.o -o mojo.so
```

## Residual risks

| Risk | Detail |
|---|---|
| Inline suppressions | ShellCheck `# shellcheck disable=` and Checkov `checkov:skip=` comments in the target still suppress results. CRAB's engine runs ignore Bandit `# nosec`, Opengrep `nosemgrep` and `gitleaks:allow`. The [PowerShell exporter](#powershell-inputs) includes suppressed diagnostics. |
| Ignore files in the target | OSV-Scanner runs with `--no-ignore`. Gitleaks uses its private working directory for `--gitleaks-ignore-path`. Saved-report coverage depends on how its producer was invoked. |
| Directory-scoped configuration | Checkov 3.2.495 adds `DIR/.checkov.yaml` to its config search only when `--directory` appears as a separate argument. CRAB passes `--directory=DIR` instead. This relies on Checkov internals. Review this, and any new configuration discovery in other engines, before updating the lock file. |
| Engine parsers | Engines parse untrusted files. Process isolation limits configuration, environment and time. It does not sandbox file system or network access. Use the container image with `--network none` for strong isolation. |
| Pip engine supply chain | bandit and checkov install only the hash-locked wheels in their requirement files. Checkov's own wheel is rebuilt from the hash-checked upstream wheel and must still match its locked hash. A compromised release cannot change them, but the locked set must be reviewed when it is regenerated. |
| Images | `trivy-image` reads local images when offline. Pulling from a registry needs `--online`. |
| Windows process trees | Timeouts use `taskkill /T`. POSIX resource limits do not apply on Windows. |

[Bandit JSON](https://bandit.readthedocs.io/en/latest/formatters/json.html) · [Opengrep](https://github.com/opengrep/opengrep) · [OSV-Scanner offline mode](https://google.github.io/osv-scanner/usage/offline-mode/) · [Trivy air-gapped use](https://trivy.dev/docs/latest/advanced/air-gap/) · [Gitleaks](https://github.com/gitleaks/gitleaks) · [Architecture](architecture.md) · [Reporting](reporting.md) · [CI](ci.md) · [Language coverage](coverage.md)

### Investigating partial coverage offline

An Opengrep reason of `interfile_depth_limit.<rule>` means that cross-file rule
(`crab-python-request-sql`, `crab-python-request-url` or `crab-python-request-path`)
reached its call-depth bound. Findings collected before
the limit remain in the report. From a trusted directory outside the checkout,
set TARGET to the absolute checkout path and rerun the installed engine at a finite
depth (six in this example). Keep raw engine output private as it can contain source.

```sh
cp "$(crab-risk-scan rules)" ./opengrep-v1.yml
opengrep scan --config opengrep-v1.yml --enable-interfile --interfile-depth 6 \
  --project-root "$TARGET" --no-git-ignore --disable-nosem --x-ignore-semgrepignore-files \
  --json --output opengrep-depth6.json "$TARGET" &&
crab-risk-scan scan "$TARGET" --engines none --opengrep opengrep-depth6.json --output depth6.json
```

### Keeping raw engine reports

`scan` and `ci` accept `--keep-raw DIR` to debug an engine result, for example an `invalid_report.DETAIL` error. After the engines finish, CRAB creates DIR (mode 0700 on POSIX) and copies each executed engine's report into it, unchanged and mode 0600:

- `NN-PRODUCER.json`, where NN is the input number in the report's `imports[].input` and PRODUCER is the producer name (`osv` for OSV-Scanner). A report larger than 64 MiB is cut there and named `NN-PRODUCER.truncated.json`. The copies total at most 1 GiB: a file that does not fit is skipped (`size_budget`), and later, smaller files are still copied.
- `NN-shellcheck.batch-K.json`, ShellCheck's per-batch output, only when ShellCheck failed.
- `run-manifest.json`, when the scan has a revision: a [run manifest](#run-manifest) of the engines that ran, with their status and reason. It lists a complete or partial engine only when its report was copied.

A failed or timed-out engine's report is copied as the engine left it; an engine that wrote nothing has no file. If the scan is interrupted, the engines that had finished are still copied. Saved reports given with `--PRODUCER` or `--run-manifest`, image archives, SBOMs and engine stderr are not copied. With `--engines none` the option is refused.

DIR must not exist yet, its parent must exist, and it must not overlap the scanned directory, `--output-dir` (in `ci`, `crab-results` by default), the engine cache or, in `ci`, the CI workspace. Its path gets the same checks as report outputs ([output files and directories](reporting.md#output-files-and-directories)): no folder on it may be a link or junction inside the scanned directory, the CI workspace or the working directory, nor on POSIX a link owned by another user. The path is checked when the options are read and again when DIR is created. On POSIX every copy is then created in the folder that was made, through an open directory descriptor, so renaming DIR during the copy cannot redirect it; on Windows the folder's identity is checked again before each copy. Existing folders are compared by identity, so an alias or a differently cased name on a case-insensitive volume is refused. A folder that does not exist yet, such as `ci`'s artifact folder, is compared by name, ignoring letter case and Unicode normalisation. Because a name check cannot see every alias (Windows short names, for example), `--output-dir` is compared again by identity when the outputs are written: if it is, contains or lies inside the raw folder, nothing is written to it and the command exits 2 (`--output-dir overlaps the --keep-raw folder`). Copying is fail-closed: a refused copy exits 2 after the outputs are written. `scan` prints `crab-risk-scan scan: error: cannot keep raw reports: REASON` and `ci` prints `error: keeping raw reports failed: REASON`. When the scan itself failed, nothing is written to `--output` or `--output-dir` (`ci` still writes `crab-run.json`), and both commands print the scan error followed by that REASON line. Only `ci` records REASON, as `raw_error` in `crab-run.json`. The first refusal is reported; the other files are still attempted. REASON is one of `exists` (DIR appeared after the options were checked), `not_directory`, `permission_denied`, `symlink` (an engine report, or a folder on DIR's path, became a link, or DIR was replaced while it was created), `not_regular_file`, `unreadable`, `write_failed` or `size_budget`. A `run-manifest.json` that cannot be written completely is removed, so a replay never reads a truncated list. On success the option adds no output, and `report.json`, stdout and the exit status are the same as without it. The [scan worker](server.md#workers) never keeps raw reports.

To replay the adapters on the kept files, run from the same checkout path:

```sh
crab-risk-scan scan "$TARGET" --engines none --run-manifest raw/run-manifest.json --revision "$REVISION"
```

Replayed inputs have origin `manifest`. A replay skips two checks that only apply to a live run: the archive identity check of `trivy-image` reports from `--image-archive`, and the check that Checkov reported only the frameworks CRAB selected. Those inputs can therefore import differently.

The files are raw engine output. They can contain source lines, secret context (Gitleaks redacts the secret itself) and Checkov resource hashes. Keep them private: never upload them as a CI artifact, attach them to an issue or put them in a cache.

Check the new report's errors and imports. A saved report without producer errors
is marked `imported`. Another depth warning means analysis is still partial.

A Compose reason such as `compose_interpolation.line-12` points to the YAML
scalar on line 12 of the file in the scan error. Other `.line-N` reasons
([Compose](detection-rules.md#docker-and-compose), `SyntaxError.line-N`) give the line the same way. CRAB leaves that value unresolved.
To check defaults offline, copy the file to an isolated directory as `compose.yaml`,
substitute the declared defaults in the copy, and scan that directory with
`crab-risk-scan scan DIRECTORY --engines none`. Record the result as default-only.
For a trusted deployment, render its actual Compose file set, profiles and environment
with the operator's normal `docker compose config` invocation. Save the rendered
output as `compose.yaml` in a separate private directory and scan that directory.
Rendered files may contain secrets. Keep them out of source control and reports.
Each result describes only the configuration scanned.


### Image vulnerability layer and base evidence

For local verified archives, CRAB retains the ordered original stored layer SHA-256 digests and uncompressed DiffIDs. It matches Trivy's package layer metadata to a unique layer in the private uncompressed export. A missing, conflicting or ambiguous identifier remains unknown; saved Trivy reports without a verified archive cannot establish layer origin. OCI history indices are zero-based, excluding metadata-only entries when associating layers, and only a consistent history-to-layer count is mapped. Build commands, raw history, arbitrary paths and secret values are never copied. A layer association is producer-reported package metadata provenance, not proof of the specific installation command or the Dockerfile source line. Squashed or absent history does not prove a build step.

For a single candidate archive, pass `--base-image BASE.tar --base-image-digest sha256:EXPECTED` with `scan` or `ci`. Supply the trusted expected digest from your protected build records; CRAB verifies the archive, selects that digest and checks the same Linux platform and the complete ordered DiffID prefix. It never fetches a base. A nonprefix (including multi-stage copies and squashing), incompatible platform or missing evidence produces `image_base_unverified` / exit 2, and attribution stays unknown. A layer in a verified prefix suggests the base-image maintainer; an OS package reported in a later layer suggests the image maintainer, and a language package in a later layer suggests the application maintainer. These are suggested roles, not actual CODEOWNERS identities or proof that a package was never changed by a later layer. Existing ownership, fingerprints and exceptions are unchanged.

An optional policy v1 gate can add separate severity thresholds: `{"version":1,"fail_on":"none","gates":{"image_origin":{"inherited":"critical","build_changed":"high","application":"medium","unknown":"high"}}}`. These gates never automatically suppress an inherited finding, and they respect the existing reviewed exception and new-only behavior. Unknown origins remain visible in JSON, CI and technical reports. No layer or base attribution is inferred from a tag alone.

### Effective Compose deployments (offline input)

Supply a previously rendered Compose configuration using `scan REPO --compose-rendered /trusted/deployment.yaml --compose-deployment production --compose-profile prod --compose-provenance build-123` (the same flags work with `ci`). The input must be a regular UTF-8 file of at most 1 MiB outside the checkout, to avoid accidentally treating resolved environment values as source evidence or sending them to repository engines. The deployment ID is stable across revisions; provenance and profile labels are optional nonsecret identifiers. Generate the effective configuration in your trusted deployment workflow, including only the services you intend to assess. CRAB checks the services actually present: it does not activate or filter profiles itself, invoke Compose, interpolate host variables, load env files, follow include/extends, or use deployment credentials. An absent service is not invented from a source file. Unsupported overrides and unresolved security fields leave the rendered scope partial; explicitly requesting a missing parser or malformed input exits 2.

The report records a separate `container_coverage.compose-rendered` scope and `rendered_compose` provenance. Findings use the existing Compose rule IDs but a distinct fingerprint namespace, service name and rendered input line (not a checkout path/line). No raw field values or supplied input path are stored. Service map owners are matched by exact service name, never by a fabricated CODEOWNERS location. Source findings and rendered findings remain distinct. Baseline comparisons require the same repository/target, deployment, profiles and check settings plus complete compatible coverage; a new-only gate cannot pass when a rendered baseline is unverified. Keep the rendered artifact private; do not put real secrets in provenance or service names.

### Saved Docker Bench for Security evidence

CRAB imports the JSON produced by [Docker Bench for Security 1.6.0](https://github.com/docker/docker-bench-security/blob/v1.6.0/functions/output_lib.sh); other versions and the text log are not accepted. Generate and protect the artifact separately with an authorized collector. CRAB does not run Docker Bench, communicate with Docker or mount its socket. For example:

```sh
crab-risk-scan scan ./checkout --engines none \
  --docker-bench /trusted/bench.log.json \
  --docker-bench-target host:node-a \
  --docker-bench-expect 2.2,5.4 \
  --docker-bench-max-age 30
```

The operator assigns a stable, nonsecret host or workload identity. This is not cryptographic proof of host identity or collection authenticity. An explicit check set is required for complete coverage; a filtered report cannot prove a missing check passed. INFO and NOTE are unverified, not PASS. Missing expected checks, stale or future timestamps, invalid format and conflicting/multiple assessments produce partial coverage and exit 2. Duplicate sanitized assessments are deduplicated. The input must be a regular file outside the scanned checkout, at most 4 MiB. Only validated check IDs, results, collection timestamps, producer version and the operator label are stored; descriptions, details, items, remediation, file names and raw output are discarded. Do not put secrets in identity labels.

WARN creates a medium-severity review observation in the container category, not a confirmed CVE. Section 4/5 checks are runtime-collection evidence, not offline image scan evidence; other sections are host configuration evidence. A service-map entry matching the identity suffix (e.g. node-a) assigns owners without inventing checkout paths. The original host-specific check IDs and results remain under runtime_assessments; there is a separate runtime-bench coverage scope. Runtime fingerprints include the identity and benchmark version. Baselines require the same repository/target, matching host/workload identity and explicit check coverage. Absent runtime findings remain unverified; they are never automatically marked fixed. New-only gating fails closed on incomparable runtime baselines.


### Offline image reference policy (#77)

Pass `--image-reference-policy /trusted/images.json` to `scan` or `ci`. Example JSON: `{"version":1,"require_digest":true,"registries":["docker.io","registry.example"],"namespaces":["docker.io/library","registry.example/team"],"images":["alpine","registry.example/team/app"]}`. The optional lists are intersected when present; an empty list denies all. Images are exact repository names without tags or digests; namespaces require an exact component boundary. Docker Hub aliases and default library names normalize; tags alone are not immutable. Unresolved references are unknown (exit 2); missing local archives are independent. Exact-line Checkov CKV_DOCKER_7 evidence is linked by fingerprint, without hiding either producer. This applies to discovered source references, not deployment-time substitutions or registry provenance. No registry calls are made. Without the flag existing behavior is unchanged.


### Offline OS lifecycle (#80)

Pass `--image-lifecycle /trusted/lifecycle.json` with one or more local `--image-archive` inputs. Use an operator-maintained snapshot from the distribution vendor's support lifecycle: `{"version":1,"source":"vendor-snapshot","as_of":"2026-01-01","releases":[{"family":"example","version":"1","end_of_support":"2026-06-30"}]}` (illustrative values, not real vendor dates). Refresh the snapshot from authoritative vendor sources at least every 90 days; exact ID and VERSION_ID matches only, no guessing major/minor versions. The support end date is inclusive. CRAB reads literal OS identity from verified layer bytes, never executes os-release or extracts to the host. Conventional /etc/os-release links to /usr/lib/os-release are supported; unsupported links, missing identity (scratch/distroless), ambiguous metadata, stale/future data and absent exact release rows are unknown (exit 2). JSON and CI output retain digest, identity, source/date, end date and remaining days. Policy v1 `{"version":1,"fail_on":"none","gates":{"image_eol":true}}` fails on EOL independently of CVEs, severity, suppression or new-only; missing coverage fails closed. No network refresh is performed by a scan.


### Offline image secret review (#76)

Enable `--image-secrets` with a verified local `--image-archive`. CRAB examines regular file bytes as layers are verified, runtime configuration (including ENV), legacy container configuration and history. Overlay whiteouts and later replacements retain prior observations as deleted or overwritten, separately from final filesystem findings. The detector pack recognizes private key markers, GitHub token shapes, AWS access-key identifiers and credential assignments; these are high-severity review signals, not proof that a credential is valid. Binary encodings, encrypted/packed content and secrets outside those detectors may be missed. Files over 1 MiB, total file capture above 128 MiB per archive, more than 4096 observations, unavailable history/configuration, unsupported platforms and ambiguous layer paths yield partial/unknown coverage and exit 2. No symlink is followed; same-layer hard links retain detector provenance. No file is extracted or executed. Only fixed detector IDs, digest, layer/member coordinates, a path with nonallowlisted components redacted, and history indices are retained. The value and value hash are never persisted; source credential exceptions requiring keyed material are not eligible for these observations. The default image-secret gate is independent of the repository secret gate: set `gates.image_secrets` false to disable that gate (severity policy still applies), or true to additionally require complete image-secret coverage. A missing baseline observation is not automatically a verified fix. Without the flag existing archive secret coverage remains unsupported.

### Offline image signature and provenance verification (#89)

Opt-in: install the `image-trust` extra (`python -m pip install '.[image-trust]'`, sigstore-python 4.6.0; the scanner image includes it) and pass `--image-trust-policy /trusted/image-trust.json` with one or more local `--image-archive` inputs to `scan` or `ci`. Without the extra the option exits 2 with `--image-trust-policy requires the image-trust extra`. Nothing is fetched: no registry, Rekor, TUF or OCI referrers lookup. Evidence comes only from:

| Input | Trust |
|---|---|
| `--image-trust-policy FILE` ([image-trust-policy-v1](../crab_risk_scan/schemas/image-trust-policy-v1.schema.json)) and the `trusted_root` and `key` files it names | Operator files: absolute paths outside the scanned directory and, for `ci`, outside the CI workspace. Strict JSON (duplicate keys and `NaN` refused), policy at most 64 KiB. Errors are fixed text, exit 2 |
| `--image-trust-bundle FILE` (repeatable, at most 32, 1 MiB each) | Untrusted evidence: one Sigstore bundle per local regular file, media type `application/vnd.dev.sigstore.bundle+json;version=0.2` or `;version=0.3` or `application/vnd.dev.sigstore.bundle.v0.3+json` |
| BuildKit provenance in the archive | Untrusted and unsigned: attestation manifests (`vnd.docker.reference.type=attestation-manifest`) that the index listing the image attaches to its manifest digest, and their `application/vnd.in-toto+json` layers with a SLSA `in-toto.io/predicate-type`; digest- and size-verified, at most 8 statements, 4 MiB each and 16 MiB per image. SBOM attestations are never read |

```json
{"version": 1,
 "trusted_root": "/etc/crab/sigstore/trusted_root.json",
 "signature": {"required": true, "accept_index": false,
   "signers": [{"issuer": "https://token.actions.githubusercontent.com",
                "identity": "https://github.com/acme/app/.github/workflows/release.yml@refs/heads/main"},
               {"key": "/etc/crab/keys/release.pub"}]},
 "provenance": {"required": true,
   "signers": [{"issuer": "https://token.actions.githubusercontent.com",
                "identity": "https://github.com/acme/app/.github/workflows/build.yml@refs/heads/main"}],
   "builder_ids": ["https://github.com/actions/runner/github-hosted"],
   "build_types": ["https://actions.github.io/buildtypes/workflow/v1"]}}
```

At least one of `signature` and `provenance`. Issuer, identity (certificate SAN), builder ID and build type match exactly. `key` names a PEM SubjectPublicKeyInfo, ECDSA P-256 or P-384 (at most 16 keys). Omitted `builder_ids`/`build_types` leave that part unconstrained, reported as `builder: unconstrained`. `required: false` records the check without enforcing it. `accept_index: true` also accepts a signature over the digest of the content-addressed image index that listed the image; provenance always needs the image's own manifest digest.

Obtain bundles on a connected system, then stage them with the archive: `cosign sign --bundle` / `cosign attest --bundle` when signing, `cosign download attestation` or another OCI referrers client for published attestations, or GitHub artifact attestation bundles (one bundle per file; split JSON Lines downloads). Stage `trusted_root.json` from the Sigstore instance's TUF repository (for example `cosign trusted-root create` or the `trusted_root.json` target a TUF client verified) and refresh it whenever the instance rotates keys: CRAB never runs TUF. Signature predicates are `https://sigstore.dev/cosign/sign/v1` DSSE statements and message signatures; provenance predicates are SLSA `v1` and `v0.2` DSSE statements. Other predicate types are not evidence.

Each bundle is verified once: certificate bundles by sigstore-python against `trusted_root.json` only (chain, embedded SCT, inclusion proof with signed checkpoint or signed entry timestamp, log body binding, signature), then the policy signers are matched on that certificate; key bundles by the configured keys. A bundle is evidence for an image when a claimed subject equals its manifest digest (`bound: manifest`) or, for signatures with `accept_index`, the index digest (`bound: index`). Others count in `container_coverage["image-trust"].unbound`.

| Item status | Meaning |
|---|---|
| `verified` | Cryptographically valid, signer allowed, bound, and for provenance the builder allowed |
| `invalid` | `signature_invalid`, `verification_failed` (tampered payload, certificate, log entry, proof, checkpoint or timestamp; CA outside the trusted root), `signer_not_allowed`, `builder_denied` |
| `unsigned` | BuildKit statement from the archive; `subject` (`matched`/`mismatch`) and `builder` are still recorded |
| `unverifiable` | `trusted_root_missing`, `trust_material_missing` (log, CT log or CA key absent from the trusted root), `bundle_version_unsupported`, `algorithm_unsupported`, `tlog_kind_unsupported`, `payload_type_unsupported`, `attestation_unreadable` |

Per image and check: `verified` if any bound item is verified; else `undetermined` if any is unverifiable or the attestations exceeded the limits (`attestation_limit`); else `not_satisfied` with `invalid` reasons, `unsigned_only` or `missing`. Docker save archives have no manifest digest: every check is `undetermined` (`manifest_digest_unavailable`). The verdict (`image_archives[].trust.verdict`) is `not_satisfied` if a required check is, else `undetermined` if one is, else `satisfied`.

| Required check outcome | Result | Remediation |
|---|---|---|
| Signature missing or unsigned only | `CRAB-IMGTRUST-001` (medium) | Sign the image digest with an allowed signer (`cosign sign --bundle`) and pass the bundle |
| Signature invalid or signer not allowed | `CRAB-IMGTRUST-002` (high) | Treat the image as untrusted; re-sign with an allowed identity or key, or correct the policy signer |
| Provenance missing or unsigned only | `CRAB-IMGTRUST-003` (medium) | Publish signed SLSA provenance for the digest (`cosign attest --bundle`, GitHub artifact attestations); unsigned BuildKit attestations never satisfy the check |
| Provenance invalid, signer not allowed or builder denied | `CRAB-IMGTRUST-004` (high) | Rebuild on an allowed builder and build type, or correct the policy |
| Undetermined | `errors[]` `image_trust_undetermined.REASON`, exit 2 | Stage the missing trust material, a supported bundle or an OCI export with manifest digests |

Policy v1 `gates.image_trust: true` adds violation `image_trust` with the number of `not_satisfied` images, independent of `fail_on`, exceptions and disabled rules, and error `image_trust_coverage_missing` when an image lacks a determinate verdict. Reports never contain identities, builder strings, certificates, statements or bundle bytes: signers appear as `{"policy_index": N}` or `{"key_sha256": HEX}` and predicates as fixed tokens. `policy_sha256` hashes the policy file; trust findings are never unchanged or verified-fixed in comparisons.

Limits: no revocation checks; key bundles' transparency-log entries are not verified (a key bundle proves the configured key signed, not that the signature was logged); BuildKit attestations are unsigned by default and only describe; index signatures are opt-in and never establish who built a child.

### Container acceptance tests

The regular offline unit suite covers verified archive digests, missing and conflicting layer identifiers, squashed and copied layers, image comparison, effective Compose input isolation and Docker Bench validation. The Live engines CI job additionally runs `tests/test_live_layer_acceptance.py` against the pinned Trivy executable and prepared offline advisory database. Its archives contain synthetic package metadata, not executable packages; no image pull, Docker daemon or benchmark execution is required. The fixture checks an inherited vulnerable package, an upgraded but still vulnerable package, a whiteout removal, report output and an explicit unknown-origin policy gate. These checks verify producer metadata provenance, not reconstruction of a Dockerfile command or general filesystem package installation history.
