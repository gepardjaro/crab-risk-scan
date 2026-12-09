# CRAB roadmap

The CLI, CI runner and self-hosted WebUI use one scanning core. The core never depends on the WebUI, an external API or a database server. Phases 1–4 describe the implementation and its acceptance targets, not a published release. **0.3.0 is a candidate on hold**: see the [release decision and evidence](release-0.3.0.md) and [measured coverage](gap-analysis.md#7-status-in-030).

```mermaid
flowchart TD
  CLI["CLI: crab-risk-scan scan"] --> CORE
  RUN["Runner: crab-risk-scan ci"] --> CORE
  WEB["WebUI + API: crab-risk-scan serve"] --> JOBS["Job queue"]
  JOBS --> WRK["Workers: crab-risk-scan worker"]
  WRK --> CLI
  CORE["Core: orchestration, adapters, normalization, correlation, policy, prioritization"] --> ENG["Pinned engines: SAST, secrets, IaC, SCA, SBOM"]
  CORE --> REP["Reports: JSON, SARIF, Markdown, HTML, CSV, DOCX, Code Quality, VEX, CycloneDX, SPDX"]
  RUN -. "connected mode" .-> WEB
```

## CLI migration

`worker` now exits 2 at startup when `--server` is plain http to a host that is not loopback (`localhost`, `127.0.0.1`, `::1`; other `*.localhost` names count as remote), because the instance-wide worker token would otherwise travel unencrypted. Use https, or pass the new `--allow-insecure-server` flag for a trusted private network. It also exits 2 when `--server` contains credentials; remove them from the URL. The bundled `compose.yaml` passes the flag, so rebuild the worker image when you update (`docker compose up -d --build worker`): an older image rejects the unknown flag. Custom Compose overrides, Kubernetes manifests or systemd units that copied the old worker command need the flag too. See [server administration](server.md#workers).

Scripts that captured stdout from `admin create-token` must pass `--output-file FILE` and read the token from that new file in a private directory. See [server administration](server.md).

`engines install` and `scan` behave as before without the new [engine manifest](integrations.md#engine-integrity-manifest) options. `engines install --manifest FILE` records an installation, and `--engine-manifest FILE` or `CRAB_ENGINE_MANIFEST` turns on strict mode. Existing installations need one `engines install --manifest FILE` run to get a manifest. Strict mode adds the import reasons `not_in_manifest`, `integrity_failed`, `manifest_outdated`, `manifest_invalid` and `version_unknown`, and the SBOM errors `sbom_integrity_failed`, `sbom_not_in_manifest` and `sbom_manifest_outdated`. Report schema 3 is unchanged. With `--output` SBOM files, CRAB now writes the report files first, so a failed inventory no longer prevents `report.json`. Syft runs with the scanned folder removed from its `PATH`, like the other engines.

Output paths are now checked before writing ([output files and directories](reporting.md#output-files-and-directories)). These invocations fail with exit 2: an output folder or file reached through a symbolic link or junction inside the scanned directory, the CI workspace or the working directory; an existing destination that is a link, directory or special file; and on POSIX a link owned by another user. Pass a destination outside the checkout instead. New output directories are created with mode 0700, and `sbom --output` now creates a missing parent directory instead of failing. The GitHub Action writes to a new private folder under `$RUNNER_TEMP` unless `output-dir` is set; a chosen `output-dir` must be new or empty. The Azure Pipelines template refuses a non-empty results folder. The Jenkins scan stage fails when `ci` exits 2.

ShellCheck now also receives files without a shell extension whose first line is a `sh`, `bash`, `dash` or `ksh` shebang, such as Git hooks or `deploy.prod` ([issue #163](https://github.com/jarhu/crab-risk-scan/issues/163)). Common extensions that name another language, data, documents, media or archives are not probed. A target whose only shell scripts lack a shell extension previously recorded ShellCheck as `skipped/not_applicable`. Such a scan can now report new SC2046, SC2068, SC2086 or SC2294 findings or a `partial` row. Without ShellCheck installed, `auto` records `skipped/not_installed` and keeps the exit status, while `--engines all` or `--engines shellcheck` records `failed/not_installed` and exits 2. Engine runs now report pack revision `crab-shellcheck-v2` instead of `shellcheck-default`. A ShellCheck finding missing against a `shellcheck-default` baseline stays unverified until a comparable baseline is available. Against such a baseline, existing findings in unchanged scripts without a shell extension can appear as new and count towards new-only gates.

### Image baseline report compatibility (#83)

Schema 3 remains the report format, but local archive scans now add `image_archives[].repository_names` even without `--new-since`, and may add `advisory_db`. Image comparisons add `comparison.images` and may report `image_baseline_unverified`. Older schema-3 validators reject these optional additions (including the receiving CRAB server, which returns HTTP 422). **Upgrade all receiving server instances and external report validators before upgrading scanners, workers or CI images.** Historical reports remain readable by the new consumers, but regenerate image baselines with the new scanner and comparable offline database evidence before using new-only image gates. Keep matching scanner and consumer versions during rollout; roll back the producers before rolling back consumers. Do not remove coverage fields to bypass validation.

### Image layer and base provenance compatibility (#81, #82)

Successful local archive scans now record `image_archives[].layers`, including verified stored digests, DiffIDs and optional history indices, even without `--base-image`. Archive records may also contain `base`, and image vulnerability findings may carry `image_layer` and `image_origin`. The report remains schema 3, but earlier strict validators reject these optional additions; older receiving CRAB servers return HTTP 422. **Upgrade every receiving server instance and external schema validator before upgrading scanner, worker or CI images.** Historical reports remain readable, but cannot provide the new provenance evidence. Rescan to obtain it rather than inferring missing origins. Policy v1 also gains optional `gates.image_origin` thresholds and report violation identifiers: upgrade policy validators before using these gates. If rolling back, roll back producers before consumers and stop using the new policy options.

### Effective Compose report compatibility (#84)

Reports using `--compose-rendered` add optional schema-3 `rendered_compose` deployment metadata, `container_coverage.compose-rendered`, finding-level `rendered_compose` evidence and comparison coverage. Older strict schema validators and receiving CRAB servers reject these additions (HTTP 422). Upgrade all receiving server instances and external validators before enabling rendered Compose in upgraded scanners, workers or CI images. Historical reports remain readable; regenerate rendered baselines with matching deployment, profiles and check settings before enabling new-only gates. SARIF uses synthetic deployment/service URIs and preserves the rendered line in result properties, not as a checkout location.

### Saved Docker Bench report compatibility (#85)

Reports using `--docker-bench` add optional schema-3 `runtime_assessments`, `container_coverage.runtime-bench`, finding-level `runtime_assessment` and `comparison.runtime_bench`. Older strict validators and receiving CRAB servers reject these additions (HTTP 422). Upgrade receiving servers and external report validators before enabling Docker Bench imports in scanners, workers or CI. Historical reports remain readable but lack runtime evidence; collect a fresh assessment with explicit expected checks before using runtime new-only gates. Roll back producers before consumers.

### Image reference policy compatibility (#77)

Opt-in `--image-reference-policy` adds schema-3 `container_coverage.image-references` and finding `image_reference` fields. Upgrade receiving servers and external validators before enabling it. Existing reports remain readable; historical reports do not establish this policy coverage.

### OS lifecycle compatibility (#80)

Opt-in `--image-lifecycle` adds `image_archives[].os_lifecycle` and policy v1 `gates.image_eol` with its corresponding violation. Upgrade receiving schema-3 validators, servers and policy validators before enabling these options. Older reports remain readable; they cannot establish lifecycle coverage.

### Image secret report compatibility (#76)

Opt-in `--image-secrets` extends `image_archives[].secrets` with complete/partial, adds `secret_coverage` and finding `image_secret`, and adds policy v1 `gates.image_secrets` and its violation identifier. Upgrade receiving servers, external report validators and policy validators before enabling the feature. Older reports remain readable but provide no image-secret evidence. Roll back producers before consumers.

## Decisions

| Topic | Choice | Reason |
|---|---|---|
| Command name | `crab-risk-scan` with subcommands `scan`, `ci`, `serve`, `worker` | Bare `crab` and "Crab-Runner" already identify other projects |
| Python | 3.11 or newer | Python 3.10 reached end of life in October 2026. Current FastAPI and SQLAlchemy releases require 3.11. |
| Core dependencies | Standard library only, with `argparse` for the CLI | The core CLI can be installed from one wheel. Optional parsers, engines and their data require separate staging. |
| Optional extras | `docx`, `server`, `postgres`, `pinch` | Each interface pulls its own dependencies |
| Policy and exception files | JSON, versioned | Matches the run manifest and keeps one input convention |
| Server | FastAPI with SQLAlchemy. SQLite by default, PostgreSQL optional. React and TypeScript UI built with Vite. | Matches the planned stack. One process for small installations. |
| Workers | The stock scanner image runs `crab-risk-scan worker`, which calls the CLI in a subprocess | The scan path is identical in every mode. Workers need no server dependencies. |
| Offline operation | Stage both `engines install` (version- and hash-pinned tools) and `db update` (rolling Trivy and OSV data) with network access. | Transfer the prepared runtime and cache outside the target; select the cache via `CRAB_CACHE_DIR` or `--cache-dir`. Offline flags do not replace network isolation. |
| Isolation | Restricted environment, private working directory, timeouts and POSIX resource limits. Containers add `--network none` or an internal network. | Third-party engines parse untrusted repositories |
| Outbound network | Optional [network policy](network.md): an operator file at a fixed system location, narrowed by `CRAB_NETWORK_POLICY` and `--network-policy`. It lists exact HTTPS origins per purpose (upload, server, git, engines, databases, analysis). CRAB connects directly, without proxies, and refuses engine traffic unless `engine_network` is `allow`. | Destinations that a checkout, flag or environment variable chooses cannot widen the operator's policy. CRAB can check only its own connections. |

## Module layout

| Logical module | Location |
|---|---|
| crab-core | `crab_risk_scan/pipeline.py`, `engines.py`, `integrity.py`, `reporting.py`, `triage.py`, `enrich.py`, `netpolicy.py` |
| crab-adapters | `crab_risk_scan/adapters.py`, `engines.lock.json`, `engines/` |
| crab-cli | `crab_risk_scan/__main__.py` |
| crab-runner | `crab_risk_scan/runner.py`, `integrations/` |
| crab-api | `crab_risk_scan/server/`, `crab_risk_scan/worker.py` |
| crab-web | `web/` (built into `crab_risk_scan/server/static/`) |
| crab-reporting | `crab_risk_scan/reports/` |
| crab-sbom | `crab_risk_scan/sbom.py` |
| crab-policies | `crab_risk_scan/policy.py`, `crab_risk_scan/schemas/` |
| deployments | `deployments/docker/`, `compose.yaml` |

## Phase 1: scanning engine and CLI

| Deliverable | Acceptance |
|---|---|
| Report schema 3 | Findings carry category and kind. Adapters retain supported evidence such as CWE, CVSS and applicable fixed versions. A JSON Schema validates report structure. |
| Line-independent fingerprints | Unrelated line shifts preserve source fingerprints. Carrying a credential exception forward also requires exact source evidence and the project key. |
| Engine orchestration | `auto` skips missing engines. `all` or named engines fail if applicable but missing. Missing required offline data or truncated engine discovery gives incomplete coverage (exit 2). |
| Generic SARIF import | SARIF 2.1.0 from any producer becomes normalized findings |
| Policy v1 and exceptions v2 | Gates include unsuppressed `kind: review` by default (`include_review: true`); opting out leaves those findings visible. Exceptions carry status, optional expiry and ticket. Stale and expired entries are reported. |
| Prioritization | Offline EPSS and KEV files enrich findings and drive gates |
| Reports | JSON, SARIF with rule metadata, Markdown, standalone HTML, CSV, DOCX, GitLab Code Quality and CycloneDX VEX |
| SBOM | CycloneDX and SPDX inventories from one Syft run, license policy findings |
| Offline databases | A prepared cache supports Trivy and OSV-Scanner under `--network none`; the [release rehearsal](release-0.3.0.md#evidence) is not proof of a published image. |
| Container configuration | Final Dockerfile `USER`; Compose privileged mode, socket mounts, writable sensitive host paths, devices and device cgroup rules, disabled confinement, explicit root, host namespaces, added capabilities and administrative ports on all interfaces, plus opt-in hardening checks; and a local OCI image archive's runtime user, reported per scope in `container_coverage`. A partially evaluated scope gives exit 2. |
| Checkov framework coverage | Each selected Checkov framework reports its own evaluation status. A missing Checkov finding is fixed only after a completed evaluation of the same framework. |
| Interfile taint | Opengrep's `crab-python-request-sql` follows Flask request input to SQL text in another file. JSON `data_flow` and SARIF `codeFlows` keep the ordered trace. |

## Phase 2: container and CI runner

| Deliverable | Acceptance |
|---|---|
| Runner | `crab-risk-scan ci` detects GitHub Actions, GitLab CI, Azure Pipelines and Jenkins, writes an artifact folder, a job summary and annotations, and exits with the policy result |
| Baseline comparison | `--new-since` distinguishes new, unchanged, fixed and unverified findings against a baseline with the same repository URL and target. A missing result is not a verified fix without comparable coverage. |
| Scanner image | Pinned engines installed with checksum verification, non-root user, offline by default |
| CI templates | GitHub Action, GitLab template with separate scan and gate jobs, Azure DevOps steps, Jenkinsfile, pre-commit hook |
| Connected mode | The runner uploads the report and SBOM to a CRAB server when given a URL and token |

## Phase 3: WebUI and API

| Deliverable | Acceptance |
|---|---|
| Deployment | `docker compose up -d` starts the API with the WebUI, one or more workers and optional PostgreSQL |
| Projects and history | Projects, scan history, upload from runners and scan jobs |
| Findings | Filtering, triage into exceptions and export of the exceptions file for CI |
| Comparison | New, unchanged, fixed and unverified findings between two scans |
| Reports | Server downloads render stored scan results; DOCX needs the optional renderer. An SBOM is downloadable only if stored with that scan. |

Job and schedule `options.engines` are checked against the engine registry (#160): unknown names, keywords mixed with names and `trivy-image` now answer 422 instead of creating a job that always failed, and the returned value is normalized (`osv` becomes `osv-scanner`).

## Phase 4: advanced reporting and centralized runners

| Deliverable | Acceptance |
|---|---|
| DOCX templates and executive summaries | Technical and executive templates, plus custom DOCX templates |
| RBAC | Administrators and project members with maintainer or viewer roles |
| Distributed workers | Leased jobs, heartbeats and automatic requeue after a lost worker |
| Scheduled scans | Cron schedules per project without duplicate runs across API instances |
| Organization dashboards | Severity, category, policy and trend views across projects |

## Migration from 0.2

`scan` becomes the full scan and absorbs `collect`. Pass `--engines none` to import saved reports without running engines. Reports move to schema 3. Fingerprints change, so regenerate suppressions as exceptions v2 files. Python 3.10 is no longer supported.

### Upgrading workers for project-confined path jobs

Stop workers before upgrading the API, then restart them with the matching worker release.
Path leases now carry their authorized scope. A worker with an incompatible lease fails
the job. Existing queued path jobs use the project's current `scan_path` because older
queue records did not retain the submitter's role. If an administrator needs to run one
of those jobs outside the project boundary, submit it again after upgrading. Setting
`scan_path` stores its canonical directory. Re-save a pre-upgrade project path that
uses a filesystem alias so workers can compare it to the resolved scan directory.

`PATCH /schedules/{id}` no longer re-validates a `source` equal to the stored one (an empty git `ref` is ignored) and no longer gives it to the caller. Previously any PATCH that carried the source, such as the WebUI's cron-only edit, re-validated it under the caller's role: maintainers got 422 on administrator path schedules, and an administrator's edit silently widened a maintainer schedule to the worker scope. An administrator who wants the wider scope now changes the source or re-creates the schedule. Clients that re-send the source unchanged need no change.

### Upgrading to posture scans

The server database moves to schema 4 on first start, which adds the nullable `scans.posture` column and the `ix_scans_project_posture` index. Stop every older API instance before starting this release: a release with schema 3 refuses to start on a schema-4 database. Existing scans are decided from the coverage stored with them, oldest first, by the schedule loop and by the next upload of the project; with `--no-scheduler`, scans stored before schema 3 also wait for history processing, which history requests trigger. Until a project's scans are decided its dashboard shows its newest scan, as before.

Scans stored by a schema-3 release did not record how many files they read, and the upgrade does not read their reports to find out. When such a scan is decided, a producer it skipped as `not_applicable` or `no_packages` counts as missing, and the zero-file rule does not apply. A project that dropped its last Terraform or lock file before the upgrade therefore keeps its older posture scan until a scan uploaded after the upgrade replaces it, or a maintainer chooses a scan with `PUT /projects/{key}/posture`. Scans stored before schema 3 are not affected, because history processing rebuilds their coverage from the report.

Dashboard `counts`, `categories`, `policy`, `trend` and top lists now cover each project's posture scan, so they can differ from `latest_scan.counts`. The API changes are additive: `posture_scan` on project items and dashboards, `posture_gap` on the project dashboard and `PUT /projects/{key}/posture`. Scans without a branch, such as worker job scans, count toward the default branch until jobs record their branch (#138). Changing `default_branch` does not rewrite earlier decisions. Posture per history stream is a possible follow-up.

### Upgrading to finding history and ownership

The server database moves to schema 3 on first start. New columns and the `history_streams` and `finding_history` tables are added without reading stored reports. Existing scans are attached to history in batches afterwards, by the scheduler and by the first history request for a project; until then `GET /projects/{key}/findings` answers `pending: true`. Upgrade every API instance before relying on history; scans stored by an older instance during a rolling upgrade are picked up the same way.

History groups scans by project, target, repository, branch and scan root. The runner reports the scan root and the scan start time in the `X-Crab-Scan-Root`, `X-Crab-Scanned-At` and `X-Crab-Upload-Id` headers, which older servers ignore; the upload body is unchanged. Scans uploaded before the upgrade, or by older runners, form their own stream per target and are ordered by receipt time. Worker scans and CI uploads of the same branch are separate streams.

`--service-map`, `--codeowners` and `--ownership-root` are opt-in. Reports produced with them carry the optional schema-3 `ownership` fields, which strict validators and older CRAB servers reject: upgrade the receiving server first. Without these flags reports are unchanged.

### Upgrading stored scans and exceptions

Schema 2 adds one scan per worker job. The upgrade keeps historical scans and preserves the result linked from each job. Any older duplicate scans remain in history with the redundant job association cleared. Upgrade workers alongside the API for retries after a lease expires.

For stable credential exceptions, configure `CRAB_CREDENTIAL_KEY` in the trusted scanner environment with a separate randomly generated 32-byte key per project, encoded as 64 hexadecimal characters. Store it in the project's secret store. The key stays out of reports and external engine environments. Re-review existing credential exceptions after upgrading or rotating the key. Findings with missing source evidence remain open and actionable under a new-only gate. Other fingerprints retain their existing semantics.

The server, CI and integration guides and `worker --help` now name `CRAB_CREDENTIAL_KEY`. `compose.yaml` passes it from `.env` to the workers. The GitHub Action adds an optional `credential-key` input, the Azure Pipelines template an optional `credentialKeyVariable` parameter (default `CRAB_CREDENTIAL_KEY`) and the Jenkinsfile an optional `CRAB_CREDENTIAL_KEY_CREDENTIAL` Secret text credential ID (default empty, no key). All three forward a non-empty key to the scan in standalone and connected mode. Finding items in the scan findings and compare API responses gain an additive `exception_eligible` boolean, derived from the stored report, and the WebUI finding drawer shows a notice instead of the triage form when it is `false`; older servers omit the field. Schema-3 reports gain an optional top-level `credential_identity` object (`key`: `missing`, `invalid` or `present`; `unidentified`: count) when credential findings lack an identity or the configured key is malformed and was ignored; `scan` prints a matching stderr warning and the `ci` console summary a `Credential identity:` line (see [reporting](reporting.md#credential-identity)). These changes are additive: no database or CLI migration, older reports omit the field, and exit statuses and gates are unchanged. A server deployment's workers apply one key to every project they serve, so separate per-project keys need separate deployments.

Schema-3 comparisons may include `unverified` for missing findings whose producer or scan target lacks comparable coverage. Older reports can omit this field.

Scans now include an optional schema-3 `container_coverage` field and can exit 2 for unresolved container
configuration. Historical reports remain readable. Update strict report validators and the receiving CRAB
server before uploading reports from the new scanner. Install the `compose` extra on standalone scanners
that evaluate Compose YAML; the scanner image includes it.

Scans now include an optional schema-3 `parser_coverage` field for the SQL, Mojo and Jinja checks. A missing
optional parser no longer adds one error per file: it is recorded as `skipped` and exits 2 only with `--engines all`.
The same applies to Compose without the `compose` extra: `container_coverage.compose` is `skipped` with
`parser_not_installed` instead of one `compose_parser_unavailable` error per file, and `--engines all`,
`--compose-hardening`, `--discover-images` or a custom `--compose-admin-ports` list (other than `none` or the
default list) adds one `compose_parser_not_installed` error (exit 2).
The server scan detail API adds `container_coverage`, and the WebUI lists applicable container scopes under Coverage.
Server ScanSummary objects (scan lists, latest scans, uploads, compare and dashboards) add `coverage_complete`, computed
from the stored coverage subset with the reports' rule; no report schema, database schema or CLI change. Many existing
`auto` scans with a skipped engine or parser now show "coverage incomplete" beside an unchanged `status`. Pipelines that relied on exit 2 for a default install without the `pinch`,
`templates` or `compose` extras should use `--engines all` or install the extras. Update strict report validators
and the receiving CRAB server first.
Checkov resource names outside the supported character set are now normalized instead of rejecting the report;
resources that were already valid keep their fingerprints.

Checkov imports can now carry per-framework coverage. A comparison needs a completed head evaluation for the missing finding's framework to call it fixed; older reports still load, but an older head cannot provide that evidence. Upgrade schema-validating consumers (including the CRAB server) before uploading reports from newer scanners.

A `--new-since` baseline now needs the same repository URL and target as the scan. `ci` fills the URL on GitHub Actions, GitLab CI, Azure Pipelines and Jenkins; with `scan`, or `ci` elsewhere, pass the same `--repository` when producing the baseline and the scan. Otherwise every finding is new and missing ones are `unverified`, so a new-only gate fails on existing findings. Saved reports keep the `new` flags of their original comparison: `gate` without `--new-since` does not check identity again, so re-run `gate --new-since BASE` for reports compared before the upgrade. Server comparisons count a finding as unchanged only between scans with the same target and repository.

Checkov now reports producer version `3.2.495+crab.1`. Against a baseline produced with `3.2.495`, missing Checkov findings are `unverified` instead of `fixed` until the baseline is regenerated.

Opengrep now reports pack revision `crab-opengrep-v2`. A missing finding from a v1 baseline is unverified until a comparable baseline is available. The DOM and React rules keep their IDs and now locate the assigned value. Multi-line findings can change fingerprint. A traced HTML write supersedes its structural review and may require a new exception review.

On Windows, the PSScriptAnalyzer engine no longer passes `-ExecutionPolicy Bypass`. Previously that Process-scope override ran the exporter despite a stricter `CurrentUser` or `LocalMachine` policy; Group Policy always took precedence. Under such a policy the input is now `failed` with reason `execution_policy` and the scan exits 2. To keep PowerShell coverage, choose one of the [supported options](integrations.md#powershell-execution-policy) for the scanner account or job.

Compose scans now report `CRAB-COMPOSE-005` to `011` by default, and `use_api_socket: true` as `CRAB-COMPOSE-002`. Existing Compose files can therefore gain findings (exit 1). They can also become partial (exit 2) when a newly inspected field is interpolated or invalid: `user`, `ports`, `devices`, `device_cgroup_rules`, `security_opt` or `use_api_socket`, for example `user: "${UID}"`. `--compose-admin-ports none` turns off the administrative-port check, and policy `rules.disabled` drops a rule's findings. The opt-in hardening checks `CRAB-COMPOSE-012` to `015` stay off unless `--compose-hardening` enables them. Non-default Compose settings add the optional `container_coverage.compose.settings` object. Upgrade strict report validators, including the receiving CRAB server, before uploading reports that use these flags. Fingerprints of `CRAB-COMPOSE-001` to `004` are unchanged.

Error and coverage reasons can now carry a dotted suffix that names the cause: `invalid_report.json_syntax`, `invalid_run_manifest.snapshot_mismatch`, `compose_invalid.unknown_capability.line-3`, `compose_override.extends.line-5`, `SyntaxError.line-2`, `ValueError.unsupported_template_syntax`. The base before the first `.` is unchanged, and so are the report schema, the exit statuses and the stdout of `scan` and `gate`. Consumers that compare reasons exactly with `invalid_report`, `invalid_run_manifest`, `compose_invalid`, `compose_override` or a parser exception class name should compare that base instead. Suffixes are fixed tokens, never input text; see [reason identifiers](integrations.md#reason-identifiers). A Compose file can now give several reasons where it gave one. On exit 2 from report errors, `scan` and `gate` now write an error summary to stderr; `ci` adds the same per-error lines to its summary. A `.sql` file that the PostgreSQL dialect cannot fully parse (another dialect) no longer fails a default or `auto` scan: `parser_coverage.sql` becomes partial with `ValueError.sql_parser_error` or `.sql_lexer_error`, as for a missing SQL parser, and only `--engines all` records an error with the file and line. Findings from statements SQLFluff recovers in such a file are now reported.

`scan` and `ci` accept `--keep-raw DIR`, which keeps a private copy of each executed engine's raw report and a replayable `run-manifest.json`. The option is additive: without it, nothing changes. With it, the report schema, stdout and exit statuses are unchanged on success; when a copy is refused, the scan exits 2 after writing its outputs, and `ci` records the reason in the new `crab-run.json` key `raw_error` (`null` otherwise). Workers never pass it. Raw reports that a killed worker job leaves in the system temporary directory are tracked separately (#158).

## Planned Docker and OCI work

GitHub milestones group upcoming work separately from the implementation phases above. See the [rule catalog](detection-rules.md) and [coverage guide](coverage.md) for current behavior.

| Milestone | Planned work |
|---|---|
| [3 · Docker misconfiguration detection](https://github.com/jarhu/crab-risk-scan/milestone/3) | Discover image references ([#75](https://github.com/jarhu/crab-risk-scan/issues/75)), detect image secrets ([#76](https://github.com/jarhu/crab-risk-scan/issues/76)), enforce digest and source policies ([#77](https://github.com/jarhu/crab-risk-scan/issues/77)), expand Compose checks ([#78](https://github.com/jarhu/crab-risk-scan/issues/78)), scan Docker and OCI exports without a daemon ([#79](https://github.com/jarhu/crab-risk-scan/issues/79)), and flag unsupported operating systems ([#80](https://github.com/jarhu/crab-risk-scan/issues/80)). |
| [4 · Finding ownership and remediation](https://github.com/jarhu/crab-risk-scan/milestone/4) | Trace affected packages to layers ([#81](https://github.com/jarhu/crab-risk-scan/issues/81)), separate inherited and application changes ([#82](https://github.com/jarhu/crab-risk-scan/issues/82)), compare image versions ([#83](https://github.com/jarhu/crab-risk-scan/issues/83)), assess rendered Compose services ([#84](https://github.com/jarhu/crab-risk-scan/issues/84)), and import saved runtime assessments ([#85](https://github.com/jarhu/crab-risk-scan/issues/85)). |
| [5 · Dependency prioritization and remediation](https://github.com/jarhu/crab-risk-scan/milestone/5) | Scan selected platforms ([#86](https://github.com/jarhu/crab-risk-scan/issues/86)), correlate per-image SBOMs with advisories ([#87](https://github.com/jarhu/crab-risk-scan/issues/87)), check Dockerfile downloads and build secrets ([#88](https://github.com/jarhu/crab-risk-scan/issues/88)), verify signatures and provenance offline ([#89](https://github.com/jarhu/crab-risk-scan/issues/89)), and map evidence to opt-in CIS and OWASP profiles ([#90](https://github.com/jarhu/crab-risk-scan/issues/90)). |

Start with image discovery and archive identity. Use verified digests and platforms to connect findings to their sources. Layer evidence supports base-image attribution, and comparable coverage is required before marking a finding resolved. Keep host assessments separate from image findings.

Verify new checks with positive and corrected offline fixtures through both `scan` and `ci`. Report missing inputs and unsupported checks explicitly. Keep secret values out of stored evidence, logs and reports.

## Later

These items from the gap analysis follow the four phases: further Opengrep taint rule packs, reachability, monorepo subprojects, an MCP server, signed report attestations and compliance mappings for OWASP, PCI DSS and the EU Cyber Resilience Act.

[Gap analysis](gap-analysis.md) · [Architecture](architecture.md) · [Integrations](integrations.md)
