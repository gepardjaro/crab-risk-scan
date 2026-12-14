# CRAB — Code Risk Analysis Bot

**The open-source security scanner with claws.**

CRAB checks a copy of a software repository for security risks: weaknesses in source code, credentials left in files, risky infrastructure and container settings, and dependencies with published vulnerabilities. It records the evidence for every finding, applies your policy, writes reports and exits with a status that a script or pipeline can act on. CRAB runs on your computer, in a continuous integration (CI) job or on a server you operate. A default scan involves no hosted service. Once its tools and data are prepared, a scan needs no network access; uploads, online engine modes and a model review of saved findings ([Report Analysis](docs/analysis.md)) are optional. Use network isolation when you scan code you do not trust.

## Start here

| Task | How CRAB runs | Who | Start with |
|---|---|---|---|
| Try CRAB, or assess a repository once, also on an offline host | Local scan: `crab-risk-scan scan` | Anyone | [Quick start](#quick-start) and [from scan to report](#from-scan-to-report) |
| Check every pull request and fix what CRAB finds | CI integration: `crab-risk-scan ci` with the GitHub Actions, GitLab CI, Azure Pipelines or Jenkins templates | Code owners | [CI runner](docs/ci.md), then [coverage](docs/coverage.md) and the [rule catalog](docs/detection-rules.md). For a walkthrough from a first scan to a finding in a pull request, follow the [code-owner guide](docs/guides/code-owners.md). |
| Triage findings, review exceptions and report to management | Reports from any mode; the server's web user interface (WebUI) and application programming interface (API) | Security teams | [Report formats](docs/reporting.md), [WebUI](docs/webui.md) and [API](docs/api.md). For a tested walkthrough from an incoming report to a reviewed disposition and a management summary, follow the [security-team triage guide](docs/guides/security-teams.md). |
| Keep scan history, triage and scheduled scans for many projects in one place | Self-hosted server: `crab-risk-scan serve` with one or more `crab-risk-scan worker` processes, or `docker compose` | System owners | [Deployment and operations guide](docs/guides/system-owners.md), then the [server reference](docs/server.md) |

The three ways to run CRAB use the same scanning core, so the same inputs produce the same report. The [architecture](docs/architecture.md) explains how.

## What CRAB checks

CRAB scans one directory: a checkout or exported snapshot of a repository. By default it reads files; it does not build, install or run the project. For containers it reads image archives and images already stored on the host, never running containers or deployed hosts.

| Area | Examples of findings | Report `category` | Report `module` |
|---|---|---|---|
| Source code, by static application security testing (SAST) | A Python call that turns off TLS (Transport Layer Security) certificate checks, request data reaching Structured Query Language (SQL) text, unsafe HyperText Markup Language (HTML) writes | `sast` | Claws |
| Credentials in files | Tokens and keys matched by Gitleaks rules, and with `--image-secrets` credential patterns in an image archive's files, configuration and history. Secret values are discarded. | `secrets` | Sniffer |
| Infrastructure as code (IaC) and container configuration | A Dockerfile whose final stage runs as root, a privileged Compose service, an image reference without a pinned digest under an opt-in policy, with opt-in `--dockerfile-build-checks` a secret-like Dockerfile `ARG`/`ENV` or a remote download piped to a shell or left unverified, Terraform, Kubernetes or CloudFormation settings checked by Checkov | `iac` | Burrow |
| Dependencies, by software composition analysis (SCA) | Published advisories for locked package versions, malicious packages, licenses your policy denies | `sca` | Shell |
| Container images | An image that runs as root, advisories for its operating system and library packages, with an opt-in `--image-trust-policy` an image without an accepted signature or signed build provenance | `container` | Exoskeleton |

Every finding in the JavaScript Object Notation (JSON) report carries `category` and `module`. Pinch is the name of CRAB's built-in rule engine (rule pack `pinch-v1`). The [coverage reference](docs/coverage.md) lists the languages and file types behind each area and where the evidence stops. The [rule catalog](docs/detection-rules.md), created in [#16](https://github.com/jarhu/crab-risk-scan/issues/16), explains every rule identifier (ID) that CRAB emits or selects.

## What CRAB needs

| Input | Required | Purpose |
|---|---|---|
| The directory to scan | Yes | The repository snapshot. Run CRAB from a trusted directory outside it. |
| Python 3.11 or newer | Yes, unless you use the scanner image | Runs CRAB. The core uses only the Python standard library. |
| External engines | No | Broader checks with Opengrep, Bandit, Gitleaks, Checkov, ShellCheck, PSScriptAnalyzer, Trivy, OSV-Scanner and Syft. OSV-Scanner queries the Open Source Vulnerabilities (OSV) database. `crab-risk-scan engines install` downloads the pinned versions and verifies their SHA-256 (Secure Hash Algorithm, 256-bit) digests. |
| Offline vulnerability databases | Only for dependency and image advisories from Trivy and OSV-Scanner | Advisory data prepared by `crab-risk-scan db update`. |
| Saved reports | No | Results of tools you already run, imported instead of or next to engine runs: Bandit, Opengrep, OSV-Scanner, Trivy, Gitleaks, Checkov, ShellCheck or PSScriptAnalyzer reports, SARIF 2.1.0 (Static Analysis Results Interchange Format) from any producer, and an existing CycloneDX software bill of materials (SBOM) with `--inventory`. |
| Dependency graph for each manifest | No | A CycloneDX SBOM whose `dependencies` graph describes one manifest at the scanned revision, given as `--dependency-graph MANIFEST BOM.json`, so that dependency findings can show which declared dependency brings in the package. For npm `package-lock.json` (versions 2 and 3) and `Cargo.lock`, `--derive-dependency-paths` reads the lockfile in the checkout instead. `scan --inventory FILE` links the components of one SBOM for the whole repository and draws no paths; `remediation --inventory MANIFEST BOM.json` uses the same pairing as `--dependency-graph` for a saved report. |
| Advisory symbol metadata | No | A local file that you curate, naming the affected Python functions and classes for each advisory: offline advisory-to-symbol metadata for Python reachability evidence, given as `--advisory-symbols FILE` from trusted storage outside the checkout. CRAB neither ships nor downloads it. |
| Policy and exceptions files | No | Your pass and fail rules, and reviewed findings. Without a policy file, the default policy fails on every open finding. |
| Baseline report | No | A trusted earlier report, so that a policy can fail only on new findings. |
| EPSS and KEV files | No | Exploit Prediction Scoring System (EPSS) scores and the Known Exploited Vulnerabilities (KEV) catalog of the US Cybersecurity and Infrastructure Security Agency (CISA), supplied as files for prioritization and gates. |
| Image archives | No | `docker save` or Open Container Initiative (OCI) exports for image checks. |
| Service map or CODEOWNERS file | No | The service and owners of each finding. |

## What CRAB produces

- **An exit status.** 0 means the policy passed, 1 that it failed and 2 that the scan is incomplete, for example because an engine failed or a required database was missing. Status 2 takes precedence.
- **Reports.** One JSON report holds the complete result. CRAB renders it as SARIF for code-scanning tools, Markdown, HTML, comma-separated values (CSV), Word, GitLab Code Quality and CycloneDX Vulnerability Exploitability eXchange (VEX) documents. Dependency findings can also carry opt-in dependency paths and Python reachability evidence, which only the JSON report, the API and the WebUI finding detail show. See [Reports](#reports).
- **An optional SBOM.** A CycloneDX or SPDX (Software Package Data Exchange) inventory of the packages Syft finds.
- **CI output.** `crab-risk-scan ci` adds annotations, a job summary and a run record, and can upload the result to a CRAB server.
- **Server records.** The self-hosted server keeps each project's scans, finding history, exceptions, jobs, schedules and dashboards.

## When you need optional components

| To get | You need | Network access |
|---|---|---|
| The built-in checks for Python TLS contexts, Dockerfile users and HTML form actions | Only CRAB | None |
| SQL and Mojo checks | The `pinch` extra. Mojo also needs a trusted compiled grammar passed with `--mojo-grammar`. | To install the extra |
| Jinja template checks | The `templates` extra | To install the extra |
| Compose checks and image references from Compose files | The `compose` extra | To install the extra |
| Engine checks for code, credentials, IaC, shell scripts and PowerShell | The pinned engines from `engines install`. PSScriptAnalyzer also needs PowerShell 7. | Once, on a connected staging host |
| Dependency and image advisories | Trivy or OSV-Scanner, and the offline databases from `db update` | On a connected staging host, and again for every refresh, because the advisory data changes independently of the engine versions |
| An SBOM | Syft from `engines install` | Once |
| Dependency paths on scan findings | Only CRAB, and a CycloneDX dependency graph for each manifest | None |
| Python reachability evidence | Only CRAB, and an advisory symbol metadata file | None |
| Word reports, a dependency remediation worklist or Report Analysis | The `docx`, `remediation` or `analysis` extra | To install the extra |
| A model review of saved findings with [Report Analysis](docs/analysis.md#providers) | The `analysis` extra and an API key for the OpenAI, Anthropic, Gemini or OpenRouter API, a LiteLLM gateway's virtual key, or a ChatGPT sign-in | To the model provider you choose, for every consented run |
| The self-hosted server | The `server` extra (`postgres` for PostgreSQL), or the server image | To install or build |

Missing components are reported, not hidden. By default (`--engines auto`) CRAB skips an engine that is not installed and lists the skip in the report's coverage section. With `--engines all`, or a named engine, a missing engine makes the scan incomplete (exit 2). An installed engine that cannot find its required database fails the scan (exit 2) even in `auto`. Without their optional parsers, SQL, Mojo, Jinja and Compose files are recorded as skipped. The scanner image built from [`deployments/docker/scanner.Dockerfile`](deployments/docker/scanner.Dockerfile) contains every engine and the `docx`, `templates`, `compose`, `remediation`, `analysis` and `image-trust` extras, but not the `pinch` extra for SQL and Mojo. It includes PowerShell only when built with `INSTALL_PWSH=true`, and the databases only when built with `PREFETCH_DB=true`.

Dependency paths and reachability evidence are opt-in: without a dependency graph or symbol metadata, findings carry no such evidence. When you supply them but they cannot answer for a finding, the finding records an explicit status, such as `not_supplied` or `unmatched_component` for paths and `unknown` with a reason for reachability, instead of implying that the code is safe. A graph or metadata file that cannot be read or is invalid stops the scan with exit status 2 before anything is scanned.

## Quick start

Use Python 3.11 or newer. These commands describe this checkout. For an installed release, consult the documentation at its [tag](https://github.com/jarhu/crab-risk-scan/releases) and the installed command’s `--help`. From this checkout:

```sh
python -m pip install .
crab-risk-scan scan examples/demo --engines none
```

The scan prints a JSON report with two medium review findings from the built-in rules and exits 1, because the default policy fails on any finding. To scan another checkout, run the installed command from a trusted working directory.

## From scan to report

This example follows one scan of the shipped [`examples/demo`](examples/demo) directory, which holds a `Dockerfile` and a Python file, `client.py`:

```sh
crab-risk-scan scan examples/demo --engines none --output-dir crab-results
echo $?
```

The command prints `1`.

1. **Scan.** `--engines none` runs only the built-in checks, so nothing else needs to be installed. The report records `"files_scanned": 2`, and its coverage section lists the built-in scopes: the Dockerfile check is `complete`, the others are `skipped` because the directory holds no files for them.
2. **Findings.** CRAB reports two findings of kind `review`: code that a person should examine. Findings of kind `vulnerability` come from advisories and from engine rules. The Weakness column names each finding's entry in the Common Weakness Enumeration (CWE).

   | Rule | Location | Severity | What it says | Weakness |
   |---|---|---|---|---|
   | `CRAB-CTR-001` | `Dockerfile:2` | medium | The final stage explicitly selects root. | CWE-250 |
   | `CRAB-PY-001` | `client.py:4` | medium | An unverified TLS context; prefer `ssl.create_default_context()`. | CWE-295 |

   This is the second finding in `crab-results/report.json`:

   ```json
   {
    "fingerprint": "1fa5a64d0eca8a0447b10388e384d006823f4c3cf7d7ac18972a325287c5e633",
    "producer": "crab",
    "producer_version": "0.3.2",
    "rule_pack": "pinch-v1",
    "module": "Claws",
    "category": "sast",
    "kind": "review",
    "rule": "CRAB-PY-001",
    "severity": "medium",
    "original_severity": "medium",
    "message": "Review use of an unverified TLS context. Prefer ssl.create_default_context().",
    "path": "client.py",
    "line": 4,
    "end_line": 4,
    "cwe": ["CWE-295"],
    "byte_offset": 10,
    "end_byte_offset": 42,
    "suppressed": false
   }
   ```

   The `fingerprint` identifies the finding across scans and survives unrelated line changes. Exceptions, comparisons and the server's finding history use it.
3. **Policy decision.** No policy file was given, so the default applies: every open finding of any severity counts, review findings included. The report's `policy` section records the decision:

   ```json
   {"passed": false, "source": "default", "minimum_severity": "unknown", "new_only": false, "include_review": true, "actionable": 2, "suppressed": 0, "disabled_findings": 0, "violations": [{"gate": "severity", "count": 2}], "expired_exceptions": [], "stale_exceptions": []}
   ```

   Severity cutoffs from `info` to `critical` exclude `unknown` findings from the severity gate. The policy output counts these as `unknown_below_threshold` when present. Other gates can still fail. Use `--fail-on unknown` to include unscored findings.

   The failed policy sets exit status 1. Add `--fail-on high` and the policy passes with exit status 0, while both findings stay in the report: a policy decides the outcome, it never hides findings. To accept one specific finding, record a reviewed exception for its fingerprint (see [policy and exceptions](#policy-and-exceptions)).
4. **Reports.** `crab-results/` now holds `report.json`, the complete record for automation and the server; `report.sarif` for code-scanning tools and editors; `report.md` for pull request summaries; `report.html`, a standalone page for people; and `report.csv` for spreadsheets. `report.md` and `report.html` start with the scan's details and the failed policy, then show a posture rating, the severity counts, the coverage table and the findings. `crab-risk-scan report crab-results/report.json --output report.docx` renders a Word document later without scanning again (with the `docx` extra), and `crab-risk-scan gate crab-results/report.json --policy FILE` applies another policy to the saved result.
5. **A dependency advisory.** Add `--trivy examples/trivy-fs.json` to import a saved Trivy report. Its synthetic advisory `CRAB-DEMO-001` describes `package-lock.json`, a file that is not part of `examples/demo`: CRAB imports the evidence as reported. The import adds a high-severity `vulnerability` finding in the package `pkg:npm/crab-demo-leaf@1.0.0` (a package URL, PURL, where URL stands for Uniform Resource Locator), which the human-readable reports rank first. The policy then fails on three findings. Dependency paths (`--dependency-graph`, or `--derive-dependency-paths` for npm and Cargo lockfiles in the checkout) and Python reachability evidence (`--advisory-symbols`) for dependency findings are opt-in; see [dependency paths in scan reports](docs/reporting.md#dependency-paths-in-scan-reports) and [dependency reachability](docs/reporting.md#dependency-reachability-python).

## Prepare engines and offline data

Prepare external engines and databases on a **connected** staging system. The following commands assume that the installed `crab-risk-scan` command is on `PATH`:

```sh
crab-risk-scan engines install --dest "$HOME/.crab/engines"
export CRAB_ENGINE_DIR="$HOME/.crab/engines/bin"
export CRAB_CACHE_DIR="$HOME/.crab/cache"
crab-risk-scan db update --cache-dir "$CRAB_CACHE_DIR"
```

The [engine lock](crab_risk_scan/engines.lock.json) pins release assets by SHA-256; Bandit and Checkov use separate hash-locked wheel lists. The database contents roll independently. Transfer the prepared runtime and the **whole cache** to the offline host, outside the target checkout. Use a matching platform and installation paths (the pip-engine launchers reference their virtual environments), or transfer a scanner image built with `PREFETCH_DB=true`. Point `CRAB_ENGINE_DIR` and `CRAB_CACHE_DIR` at the transferred directories; `--cache-dir` overrides the cache location.

Run `crab-risk-scan scan /path/to/checkout --sbom --output-dir crab-results` from a trusted directory. Scans use offline flags by default; use `--network none` with the container to enforce isolation. A [network policy](docs/network.md) limits the uploads, worker calls and downloads that CRAB itself makes to listed secure web (HTTPS) destinations, or refuses them. See [network communication and data handling](docs/data-handling.md) for what each step sends and stores. An [engine discovery policy](docs/integrations.md#engine-discovery-policy) (`--engine-policy FILE`, `CRAB_ENGINE_POLICY` or `/etc/crab-risk-scan/engine-policy.json`) limits external engines to approved installation roots and versions. The default `--engines auto` skips missing engines; use `--engines all` or name required engines to fail on a missing applicable engine. An installed database-backed engine missing its required offline database fails the scan (exit 2), even in `auto`. Exit 0 means the policy passed, 1 that it failed, 2 that the scan is incomplete. The SQL, Mojo, Jinja and Compose checks need the `pinch`, `templates` and `compose` extras (Mojo also `--mojo-grammar`); without them `auto` records those files as skipped (`parser_coverage`, or `container_coverage` for Compose) and `--engines all` exits 2. Without PyYAML, `--compose-hardening`, `--discover-images` or a `--compose-admin-ports` list other than `none` or the default list also exits 2, because those flags request Compose results. See [installation and engine selection](docs/integrations.md).

## Commands

| Command | Purpose | Exit status |
|---|---|---|
| `scan DIRECTORY [options]` | Run built-in rules and installed engines, import saved reports, link or generate an SBOM, apply the policy, write reports. `--keep-raw DIR` keeps the raw engine reports privately for [debugging](docs/integrations.md#keeping-raw-engine-reports). | 0 policy passed, 1 policy failed, 2 incomplete |
| `ci DIRECTORY [options]` | Run `scan` in a CI job: write the artifact folder, job summary and annotations, and optionally upload to a CRAB server. See the [CI runner](docs/ci.md). | As for `scan`; 2 also for a required upload that failed |
| `report REPORT.json --output FILE` | Render a saved report in another format | 0 success, 2 failure |
| `remediation REPORT.json --format json\|markdown [--inventory MANIFEST BOM.json] [--images]` | Group saved dependency findings into [remediation actions](docs/reporting.md#dependency-remediation-worklist) without rescanning. Requires the `remediation` extra (included in the scanner image). | 0 success, 2 failure |
| `analysis preview\|run\|show REPORT.json ...` | Optional post-scan [Report Analysis](docs/analysis.md): preview the redacted payload, run a consented analysis with the OpenAI, Anthropic, Gemini or OpenRouter API, a LiteLLM gateway or a ChatGPT plan, and filter model-assessed false positives. A normal scan never contacts a model. Requires the `analysis` extra (included in the scanner image). | 0 success, 2 failure |
| `analysis chatgpt sign-in\|status\|sign-out` | Sign in with ChatGPT for the `chatgpt` [analysis provider](docs/analysis-providers.md#chatgpt-plan-sign-in-with-chatgpt), which uses your ChatGPT plan instead of metered API billing | 0 success, 2 failure |
| `gate REPORT.json [--policy FILE] [--exceptions FILE] [--profile ID]` | Re-evaluate the policy and [policy profiles](docs/profiles.md) for a saved report | 0, 1 or 2 as for `scan` |
| `engines` and `engines install --dest DIR [--manifest FILE]` | List engines and versions, or install the pinned engines. `--manifest` records the installed files; `engines --engine-manifest FILE` verifies them, and `engines --engine-policy FILE` shows what an [engine discovery policy](docs/integrations.md#engine-discovery-policy) allows. | 0 success, 2 failure |
| `db update` | Prepare the Trivy and OSV-Scanner offline databases | 0 success, 2 failure |
| `sbom DIRECTORY [--format cyclonedx-json\|spdx-json]` | Generate an inventory with Syft | 0 success, 2 failure |
| `rules` | Print the path of the packaged Opengrep rule pack | 0 |
| `serve`, `worker` and `admin` | Run the self-hosted API and WebUI, run a scan worker, and manage users and tokens. See the [server reference](docs/server.md). | |

## Reports

The output format follows the file name. Repeat `--output`, or use `--output-dir` for the standard set.

To look up a finding by its rule ID, see the [detection rule reference](docs/detection-rules.md).

| Format | File name | Use |
|---|---|---|
| JSON | `report.json` | Schema 3, validated by `crab_risk_scan/schemas/report-v3.schema.json`. Automation and the server. A report that carries the opt-in dependency paths or reachability evidence needs an upgraded receiving CRAB server or validator; see the compatibility notes for [dependency paths](docs/roadmap.md#dependency-path-report-compatibility-42) and [reachability](docs/roadmap.md#python-dependency-reachability-compatibility-43). |
| SARIF 2.1.0 | `report.sarif` | GitHub code scanning, GitLab, Azure DevOps and integrated development environments (IDEs) |
| Markdown | `report.md` | Pull request summaries and audit notes |
| HTML | `report.html` | Standalone interactive report |
| CSV | `report.csv` | Spreadsheets and data analysis |
| Word | `report.docx` | Technical or executive deliverables. Requires `pip install 'crab-risk-scan[docx]'`. Custom templates are supported. |
| GitLab Code Quality | `gl-code-quality-report.json` | Merge request widget on every GitLab tier |
| CycloneDX VEX | `report.vex.json` | Vulnerability status statements from reviewed exceptions |
| CycloneDX and SPDX | `sbom.cdx.json`, `sbom.spdx.json`; `sbom-image-<digest>.cdx.json` and `.spdx.json` for each image with [per-image `--image-sbom`](docs/integrations.md#per-image-sbom-inventories-87) | Software bill of materials |

## Policy and exceptions

A versioned policy file sets the severity threshold and gates for secrets, malicious packages, known exploited vulnerabilities, EPSS scores, denied licenses, per-severity counts and new findings only. By default unsuppressed review signals count (`include_review: true`); setting it to `false` leaves them in the report but excludes them from gates. A versioned exceptions file records reviewed findings as accepted, false positive or not affected, with a reviewer, reason, optional ticket and optional expiry. Source fingerprints survive unrelated line shifts. Expired and unmatched exceptions are reported. Credential exceptions require readable, unchanged source lines and the same project-specific `CRAB_CREDENTIAL_KEY` in each scan; see [credential identity and its limits](docs/integrations.md#credential-identity). A `--new-since` baseline counts only when it names the same repository URL and directory as the scan. See [integrations and policy](docs/integrations.md).

```sh
crab-risk-scan scan . --repository https://git.example.com/team/app --policy crab-policy.json --exceptions crab-exceptions.json --new-since main-report.json --epss epss.csv.gz --kev kev.json
```

`--service-map FILE` and `--codeowners FILE|auto` add the service and owners of every finding to the report, the Markdown summary and the CI console; `--ownership-root DIR` sets the checkout root for monorepo scans of a subdirectory. Ownership never changes fingerprints, exceptions or gates. See [ownership](docs/reporting.md#ownership).

## Capability status

| Status | Capabilities |
|---|---|
| Available in this checkout | The built-in checks; runs of the nine pinned engines and imports of their saved reports; generic SARIF 2.1.0 imports; SBOMs; policy gates, exceptions, baselines and comparisons; the report formats above; the [dependency remediation worklist](docs/reporting.md#dependency-remediation-worklist), with dependency paths for each manifest from `remediation --inventory MANIFEST BOM.json` and, with `remediation --images`, image package advisories grouped by package release across images and platforms; opt-in [dependency paths in scan reports](docs/reporting.md#dependency-paths-in-scan-reports): with `--dependency-graph`, a CycloneDX dependency graph of at most 16 mebibytes (MiB) for each of up to 32 manifests, dependency findings matched by package URL list up to eight paths of installed components, not calls, from the manifest's root to the package, each of at most 32 components, or with `--derive-dependency-paths`, the same paths from npm `package-lock.json` (versions 2 and 3) and `Cargo.lock` files in the checkout ([dependency paths from lockfiles](docs/reporting.md#dependency-paths-from-lockfiles)); the JSON report, the API and the WebUI finding detail show the paths, no other report format does, and server jobs cannot request them; CI templates for GitHub Actions, GitLab CI, Azure Pipelines and Jenkins; the self-hosted server, WebUI and workers. For containers: Dockerfile and Compose checks, including opt-in [Dockerfile build-input checks](docs/detection-rules.md#docker-and-compose) for secret-like `ARG`/`ENV`, BuildKit secret mounts and unverified remote downloads (`--dockerfile-build-checks`); the image references found in them, with an opt-in policy for pinned digests and approved registries and repositories; and offline checks of local image archives: runtime user, operating system and library advisories, end of operating system support against a lifecycle snapshot you supply, an opt-in review for credentials, opt-in offline verification of local Sigstore signature and provenance bundles and BuildKit provenance against a trust policy you supply ([image trust](docs/integrations.md#offline-image-signature-and-provenance-verification-89), `image-trust` extra), layer and base-image attribution, one SBOM per scanned image, correlated with that image's advisories and licenses, and comparisons between two image versions; with `--image-platform`, every requested Linux platform of a local OCI image index or Docker manifest list. Pre-rendered Compose configurations and saved Docker Bench for Security results can be imported. See [offline image scanning](docs/integrations.md#offline-image-discovery-and-archive-scanning). Opt-in [policy profiles](docs/profiles.md) (`--profile`) for the Center for Internet Security (CIS) Docker Benchmark 1.6.0 and the Open Worldwide Application Security Project (OWASP) Docker Security Cheat Sheet map findings and evidence to versioned control identifiers, with optional thresholds; they never determine compliance. |
| Experimental | The Mojo rule `CRAB-MOJO-001`, which needs an operator-built grammar and accepts a subset of Mojo syntax. [Python dependency reachability](docs/reporting.md#dependency-reachability-python), opt-in with `--advisory-symbols FILE`: an advisory symbol file that you curate and keep outside the checkout, which CRAB neither ships nor downloads. CRAB parses a documented subset of Python import and call forms without importing or running the code, and records an observed call, no observed call in the analyzed scope, or unknown with a reason, in the JSON report, the API and the WebUI finding detail. Server jobs cannot request it. The evidence never changes severity, fingerprints, exceptions or gates, and no observed call is not proof that the vulnerable code cannot be reached. |
| Optional and connected | `--online` engine modes, including Helm chart rendering by Checkov; uploads from `ci --server`; Git sources for server jobs; [Report Analysis](docs/analysis.md) of saved findings with the OpenAI, Anthropic, Gemini or OpenRouter API (metered usage of your own key), your LiteLLM gateway or your ChatGPT plan, sent only after you consent to the previewed payload. Each needs network access that a default scan does not. |
| Not available; work tracked | Remediation deadlines ([#41](https://github.com/jarhu/crab-risk-scan/issues/41)). |
| Not available | Inspecting running containers or deployed hosts: the container checks read files, image archives, images stored on the host and saved results only. Signed reports, a Model Context Protocol (MCP) integration and regulatory qualification were proposals in an earlier comparison, not release commitments. |

## Documentation

| Document | Use it to |
|---|---|
| [Deployment and operations guide](docs/guides/system-owners.md) | Deploy the self-hosted server with Docker Compose, prove a scan and operate the service |
| [Code-owner guide](docs/guides/code-owners.md) | Run a first scan, add CRAB to CI and fix a finding in a pull request |
| [Security-team triage guide](docs/guides/security-teams.md) | Triage findings, review exceptions, compare scans and export technical and management reports |
| [Architecture](docs/architecture.md) | Understand the shared scanning core, its data model and security boundaries |
| [Coverage](docs/coverage.md) | See which languages and inputs CRAB has evidence for, and where that evidence stops |
| [Detection rules](docs/detection-rules.md) | Look up a rule ID, its trigger, default severity and limitations |
| [Integrations](docs/integrations.md) | Install engines, prepare offline databases, import saved reports, write policies and understand reason codes |
| [Network policy](docs/network.md) | Restrict or refuse the connections CRAB makes |
| [Network communication and data handling](docs/data-handling.md) | See what each operation sends and where, which credential it uses, what stays on disk and which fields reveal metadata |
| [CI runner](docs/ci.md) | Run CRAB in pipelines, protect baselines, build the scanner image and follow the release process |
| [Reporting](docs/reporting.md) | Choose report formats and templates, build a remediation worklist and add ownership |
| [Policy profiles](docs/profiles.md) | Relate findings and evidence to CIS Docker and OWASP control identifiers, and set profile thresholds |
| [Report Analysis](docs/analysis.md) | Preview, run and filter advisory model assessments of saved findings |
| [Report Analysis providers](docs/analysis-providers.md) | A LiteLLM gateway, OpenRouter routing and credits, and a ChatGPT plan through Sign in with ChatGPT |
| [Server](docs/server.md), [API](docs/api.md), [WebUI](docs/webui.md) | Configure the server, call its API and use its pages |
| [Roadmap](docs/roadmap.md) | Read migration notes for upgrades, design decisions and open work |
| [0.3.0 release decision](docs/release-0.3.0.md) | Review the qualification evidence for the first offline release |
| [Security assessment](docs/security-assessment.md) | Evaluate CRAB for an organization: deployment models, processes, files and connections, release provenance, control status and a review checklist |
| [Security policy](SECURITY.md) | Report a vulnerability in CRAB privately |
| [Contributor workflows](AGENTS.md) | Change CRAB and verify the change |

## License

Copyright 2026 Jarno Hurme.

- **Software:** Source code, executable examples, scripts, rules and configuration are licensed under the [Apache License 2.0](LICENSE).
- **Architecture and documentation:** Original project documentation, architecture descriptions and diagrams are licensed under the [Creative Commons Attribution 4.0 International (CC BY 4.0)](docs/LICENSE.md) license, except where otherwise noted.

Third-party material retains its applicable license and attribution notices. Previously granted license rights are unaffected.
