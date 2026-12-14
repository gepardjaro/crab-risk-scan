# CRAB architecture

Copyright 2026 Jarno Hurme. This architecture description and its diagrams are licensed under [CC BY 4.0](LICENSE.md), except where otherwise noted.

CRAB processes one local repository snapshot per scan. The same core serves three interfaces: the `scan` command, the `ci` runner and the self-hosted server with its workers. The core uses only the Python standard library. It never depends on the WebUI, an external API or a database.

```mermaid
flowchart TD
  S["Repository snapshot"] --> P["Pinch built-in rules"]
  S --> E["Pinned engines in restricted subprocesses"]
  R["Saved reports and run manifests"] --> A
  E --> A["Native JSON and SARIF adapters"]
  S --> Y["Syft catalogers"]
  P --> O["Normalized observations"]
  A --> O
  O --> G["Correlation groups"]
  Y --> B["CycloneDX inventory"]
  B --> J["Package links and license policy"]
  O --> J
  O --> X["EPSS and KEV enrichment"]
  O --> C["Comparison with a base report"]
  O --> T["Policy: rules, exceptions, gates"]
  G --> RPT["Schema 3 report"]
  J --> RPT
  X --> RPT
  C --> RPT
  T --> RPT
  RPT --> OUT["JSON, SARIF, Markdown, HTML, CSV, DOCX, Code Quality, VEX"]
```

## Execution modes

| Mode | Entry point | Output |
|---|---|---|
| CLI | `crab-risk-scan scan DIRECTORY` | Report files or stdout, exit status from the policy |
| Runner | `crab-risk-scan ci DIRECTORY` | Artifact folder, CI summary and annotations, optional upload to a server |
| Server | `crab-risk-scan serve` and `crab-risk-scan worker` | REST API, WebUI, scan history, triage, jobs, schedules and dashboards |

Workers run the `scan` command in a subprocess, so every mode produces the same report for the same inputs.

## Discovery and execution

Built-in checks read regular UTF-8 files of up to 1 MiB and skip symlinks and common generated directories. Without its optional parser (SQL, Mojo, Jinja, Compose) a file family is not read and is recorded as `skipped` with `parser_not_installed` or `grammar_not_configured`, in `parser_coverage` or, for Compose, `container_coverage`; that is an error (exit 2) only with `--engines all` or, for Compose, when a flag requests a Compose result: `--compose-hardening`, `--discover-images`, or a `--compose-admin-ports` list other than `none` or the default list. Without those flags Compose image references are simply not discovered; default image discovery is best effort, while `--discover-images` requires it. SQL that the PostgreSQL dialect cannot fully read makes `parser_coverage.sql` `partial`, an error only with `--engines all`; other unparseable files, and installed parsers that fail, count as coverage errors.

`--engines auto` runs each installed engine whose file types are present and records the others as skipped. `--engines all` treats a missing engine as a failure. Engines are found through `--engine-path`, then `CRAB_ENGINE_DIR`, then absolute `PATH` entries. An executable inside the scanned directory is always rejected. Each engine runs with a restricted environment, a private working directory and home, closed standard input, a timeout and, on POSIX, resource limits. Engines write their reports to a private directory outside the target, which is deleted after the scan unless `--keep-raw DIR` keeps a copy. Commands that run engines (`scan`, `sbom`, `ci`, `db` and `engines`) handle SIGTERM (exit 143) and Ctrl-C: CRAB kills the running engine and removes the temporary workspaces with the raw engine reports before it exits, and ignores further stop signals until then. On POSIX, a stop signal is held while an engine starts and while a workspace is removed, and each engine runs under a small guard process (`engine_guard.py`, about 30 ms per run) that holds a socket whose other end only the scan holds. When the scan stops a run, or exits by any route including SIGKILL and the OOM killer, the guard kills the engine's process group and reaps it; after a normal exit it also kills what the engine left in its group (where Python provides `os.waitid`). Processes that leave the engine's group with `setsid` or `setpgid` are not reached. Offline flags are the default. Apart from `--online` scans, where engines fetch their own data, `crab-risk-scan db update` is the only command that fetches vulnerability databases. Containers add network isolation.

`crab-risk-scan engines install` downloads the versions pinned in `crab_risk_scan/engines.lock.json` and verifies each SHA-256 digest before use. With `--manifest`, it records what it wrote. In strict mode (`--engine-manifest`), `crab_risk_scan/integrity.py` verifies an engine's recorded installation before each launch, and discovery through `PATH` or `CRAB_ENGINE_DIR` is not used ([engine integrity manifest](integrations.md#engine-integrity-manifest)). `crab_risk_scan/enginepolicy.py` loads the optional [engine discovery policy](integrations.md#engine-discovery-policy) from a fixed system location, narrowed by `CRAB_ENGINE_POLICY` and `--engine-policy`; under `managed` or `strict` it approves every installation by location and protection before each probe and launch, gives the engine child a `PATH` of approved folders only, and pins `--mojo-grammar` by digest. `crab_risk_scan/trustfiles.py` holds the protected reading of operator files that the network and engine policies share. CRAB's own connections (uploads, worker calls, git sources, engine and database downloads) go through `crab_risk_scan/netpolicy.py`, which applies the optional [network policy](network.md). Saved reports enter through the same adapters as engine output. They are bounded at 16 MiB each, and inventories at 32 MiB.

## Observations, groups and inventory

| Entity | Identity and purpose |
|---|---|
| Import | Ordinal, producer, origin (engine, report or manifest), version, rule pack and status. Skipped and failed entries carry a reason. |
| Observation | Producer, rule or advisory, category, kind, normalized and original severity, location and a line-independent fingerprint. Optional evidence includes CWE, CVSS, fixed version, risk type, EPSS, KEV, package, image digest, help URI, manifest-scoped dependency paths from a supplied CycloneDX graph or, on request, from the manifest's npm or Cargo lockfile in the checkout, and Python reachability evidence (static first-party calls to symbols from a supplied metadata file). |
| Group | Observation fingerprints, revision, mapping version and highest severity |
| Component | A CycloneDX component with licenses, direct-dependency status and linked observations. Components of a per-image inventory (`image_inventories`) link only observations of the same image digest; a join that the `arch`, `type` and `classifier` qualifiers cannot settle is recorded as ambiguous, not linked |

Source fingerprints hash the producer, rule, path, the whitespace-normalized content of the flagged lines, an occurrence index and a stable identity. Inserting unrelated lines therefore keeps fingerprints and their exceptions. Credential exceptions require readable source and the project’s [`CRAB_CREDENTIAL_KEY`](integrations.md#credential-identity). CRAB uses HMAC-SHA256 over the exact flagged lines. A changed credential or rotated key requires a new review. Findings without this evidence remain open. Dependency fingerprints use the package, advisory, manifest and image scope. Report-supplied paths are checked lexically and never resolved, so a UNC path in an imported report cannot make the host contact another machine.

Exact duplicates within a producer share an observation. Rule equivalence maps connect findings from different producers only when they describe the same file and complete byte extent. Dependency grouping requires the same canonical package URL, installed version and artifact scope. Equal advisory IDs and OSV aliases connect transitively within that scope. Grouping preserves each producer’s observation: finding counts and policy gates need not count one row per group. Image findings carry a validated sha256 digest and never become checkout annotations.

## Policy and reporting

Policy evaluation runs in this order: rule profile (disabled rules, severity overrides), license findings from the inventory and each complete image inventory, exceptions, comparison with a base report, then gates. Gates cover the severity threshold, secrets, malicious packages, KEV, EPSS, licenses, per-severity counts and new findings only. Exceptions carry a status (accepted, false positive or not affected with a VEX justification), a reviewer, a reason, an optional ticket and an optional expiry. Expired exceptions stop suppressing. Unmatched exceptions are reported as stale.

Recorded errors take precedence over a policy failure (exit 2). Optional engines or parsers skipped in `auto` can leave coverage incomplete without an error. Exit status 1 means the policy failed, and 0 means it passed within the measured coverage. Renderers turn one schema 3 report into every export format. See [reporting](reporting.md).

Optional Report Analysis lives in `crab_risk_scan/analysis/` and runs only through the `analysis` commands. It reads a saved report and the scanned checkout as untrusted input, rechecks each finding's fingerprint against the current source, and writes a separate analysis v1 document bound to the report by a findings digest. It never changes the report, its severities, suppressions, exceptions or policy result, and `scan`, `ci`, `report` and `gate` load only its standard-library command registration, never a provider. The remote providers in `crab_risk_scan/analysis/remote/` (OpenAI, Anthropic, Gemini, OpenRouter, a LiteLLM gateway and the ChatGPT plan) load only when a configuration names them, send through the network policy's `analysis` purpose with the standard library, and read their API key only for `analysis run`. Sign in with ChatGPT and its per-user credential store live in `crab_risk_scan/analysis/chatgpt/`, loaded only by the `chatgpt` provider and the `analysis chatgpt` commands. See [Report Analysis](analysis.md) and its [providers](analysis-providers.md).

## Server

The server is an optional extra built on FastAPI and SQLAlchemy, with SQLite by default and PostgreSQL optional. It stores uploaded and worker-produced reports, findings, exceptions, jobs, schedules, users, memberships and API tokens. Administrators manage everything. Project maintainers triage, upload, run jobs and manage schedules, and viewers read. Workers lease jobs, send heartbeats and are requeued when a lease expires. A cron scheduler enqueues due scans with a compare-and-set, so several API instances never duplicate a run, and applies the optional retention of old scans and finished jobs. Dashboards show each project's posture scan: when a scan is stored, the server compares the producers it evaluated, from its stored coverage, with those of the current posture scan and records in `scans.posture` whether it replaced it. Scans stored before schema 4 are decided from their stored coverage, oldest first, by the next upload of their project and by the schedule loop. Coverage stored by a schema-3 release has no file count, so for those scans a producer skipped as not applicable counts as missing and the zero-file rule does not apply (see [roadmap](roadmap.md#upgrading-to-posture-scans)). See [server](server.md) and [API](api.md).

## Where the security controls came from

[PR #3](https://github.com/jarhu/crab-risk-scan/pull/3) introduced the shared core, CI runner and self-hosted service. The [delivery record](https://github.com/jarhu/crab-risk-scan/blob/c9aee35af8646287569bd29a82a629e971f8b527/docs/pull-requests/PR_3_readme.md) describes the platforms and fixtures exercised at the time, not the coverage of later builds. Its [initial security review](https://github.com/jarhu/crab-risk-scan/blob/c9aee35af8646287569bd29a82a629e971f8b527/docs/pull-requests/PR_3_security_review.md) treated checkouts, imported reports and document templates as untrusted, CI hosts as credential-bearing, and users and tokens as having different permissions. Those boundaries still matter: enforce engine isolation outside CRAB, take new-only [baselines from a protected source](ci.md#trusted-baselines), and treat [worker tokens](server.md#api-tokens) as instance-wide credentials.

The initial review’s F1–F23 are **not** the [17 follow-up findings on `0e9b11f`](https://github.com/jarhu/crab-risk-scan/pull/3#issuecomment-7067294710). For the five P1s, fixes, regression evidence and what was not release-qualified at the assessed commit, see the [release ledger](release-0.3.0.md). In particular, the initial unkeyed 16-bit credential tag is no longer the exception mechanism; see [credential identity](integrations.md#credential-identity). The later [deployment checks](server.md#offline-deployment-qualification) exercise Docker, PostgreSQL and real Git; they are not a production security assessment. The [security assessment](security-assessment.md) evaluates the controls of a named revision for each deployment model and ends with a review checklist.

[Roadmap](roadmap.md) · [Integrations](integrations.md) · [Reporting](reporting.md) · [CI](ci.md) · [Server](server.md) · [WebUI](webui.md) · [Language coverage](coverage.md) · [SARIF specification](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
