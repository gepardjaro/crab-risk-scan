# CRAB — Code Risk Analysis Bot

**The open-source security scanner with claws.**

CRAB scans a local repository snapshot for source-code risks, exposed credentials, infrastructure misconfigurations and dependency advisories. It can also generate a software bill of materials (SBOM). The CLI, CI runner and self-hosted WebUI use the same scanning core. No hosted service is required. Uploads and online engines are optional; use network isolation when scanning untrusted code.

## Quick start

Use Python 3.11 or newer. These commands describe this checkout. For an installed release, consult the documentation at its [tag](https://github.com/jarhu/crab-risk-scan/releases) and the installed command’s `--help`. From this checkout:

```sh
python -m pip install .
crab-risk-scan scan examples/demo --engines none
crab-risk-scan scan examples/demo --engines none --trivy examples/trivy-fs.json --output report.md --output report.sarif
```

The first scan reports two medium review findings from the built-in rules. The second imports a saved Trivy report, ranks its synthetic high-severity advisory first and writes Markdown and SARIF files. Both exit 1 because the default policy fails on any finding. For scanning another checkout, run the installed command from a trusted working directory.

Prepare external engines and databases on a **connected** staging system. The following commands assume the installed CLI is on `PATH`:

```sh
crab-risk-scan engines install --dest "$HOME/.crab/engines"
export CRAB_ENGINE_DIR="$HOME/.crab/engines/bin"
export CRAB_CACHE_DIR="$HOME/.crab/cache"
crab-risk-scan db update --cache-dir "$CRAB_CACHE_DIR"
```

The [engine lock](crab_risk_scan/engines.lock.json) pins release assets by SHA-256; Bandit and Checkov use separate hash-locked wheel lists. The database contents roll independently. Transfer the prepared runtime and the **whole cache** to the offline host, outside the target checkout. Use a matching platform and installation paths (the pip-engine launchers reference their virtual environments), or transfer a scanner image built with `PREFETCH_DB=true`. Point `CRAB_ENGINE_DIR` and `CRAB_CACHE_DIR` at the transferred directories; `--cache-dir` overrides the cache location.

Run `crab-risk-scan scan /path/to/checkout --sbom --output-dir crab-results` from a trusted directory. Scans use offline flags by default; use `--network none` with the container to enforce isolation. A [network policy](docs/network.md) limits the uploads, worker calls and downloads that CRAB itself makes to listed HTTPS destinations, or refuses them. The default `--engines auto` skips missing engines; use `--engines all` or name required engines to fail on a missing applicable engine. An installed database-backed engine missing its required offline database fails the scan (exit 2), even in `auto`. Exit 0 means the policy passed, 1 that it failed, 2 that the scan is incomplete. The SQL, Mojo, Jinja and Compose checks need the `pinch`, `templates` and `compose` extras (Mojo also `--mojo-grammar`); without them `auto` records those files as skipped (`parser_coverage`, or `container_coverage` for Compose) and `--engines all` exits 2. Without PyYAML, `--compose-hardening`, `--discover-images` or a `--compose-admin-ports` list other than `none` or the default list also exits 2, because those flags request Compose results. See [installation and engine selection](docs/integrations.md).

## Execution modes

| Mode | Command | Use |
|---|---|---|
| CLI | `crab-risk-scan scan DIRECTORY` | Local and air-gapped assessments, consultant reports |
| Runner | `crab-risk-scan ci DIRECTORY` | GitHub Actions, GitLab CI, Azure Pipelines and Jenkins. Writes an artifact folder, job summary and annotations, and can upload results to a CRAB server. |
| Server | `crab-risk-scan serve` and `crab-risk-scan worker`, or `docker compose up -d` | Self-hosted WebUI and API with projects, scan history, triage, comparison, jobs, schedules, dashboards and role-based access |

| Command | Purpose | Exit status |
|---|---|---|
| `scan DIRECTORY [options]` | Run built-in rules and installed engines, import saved reports, link or generate an SBOM, apply the policy, write reports. `--keep-raw DIR` keeps the raw engine reports privately for [debugging](docs/integrations.md#keeping-raw-engine-reports). | 0 policy passed, 1 policy failed, 2 incomplete |
| `report REPORT.json --output FILE` | Render a saved report in another format | 0 success, 2 failure |
| `remediation REPORT.json --format json\|markdown [--inventory MANIFEST BOM.json]` | Group saved dependency findings into [remediation actions](docs/reporting.md#dependency-remediation-worklist) without rescanning. Requires the `remediation` extra (included in the scanner image). | 0 success, 2 failure |
| `gate REPORT.json [--policy FILE] [--exceptions FILE]` | Re-evaluate the policy for a saved report | 0, 1 or 2 as for `scan` |
| `engines` and `engines install --dest DIR [--manifest FILE]` | List engines and versions, or install the pinned engines. `--manifest` records the installed files; `engines --engine-manifest FILE` verifies them. | 0 success, 2 failure |
| `db update` | Prepare the Trivy and OSV-Scanner offline databases | 0 success, 2 failure |
| `sbom DIRECTORY [--format cyclonedx-json\|spdx-json]` | Generate an inventory with Syft | 0 success, 2 failure |
| `rules` | Print the path of the packaged Opengrep rule pack | 0 |

## Reports

The output format follows the file name. Repeat `--output`, or use `--output-dir` for the standard set.

To look up a finding by its rule ID, see the [detection rule reference](docs/detection-rules.md).

| Format | File name | Use |
|---|---|---|
| JSON | `report.json` | Schema 3, validated by `crab_risk_scan/schemas/report-v3.schema.json`. Automation and the server. |
| SARIF 2.1.0 | `report.sarif` | GitHub code scanning, GitLab, Azure DevOps and IDEs |
| Markdown | `report.md` | Pull request summaries and audit notes |
| HTML | `report.html` | Standalone interactive report |
| CSV | `report.csv` | Spreadsheets and data analysis |
| Word | `report.docx` | Technical or executive deliverables. Requires `pip install 'crab-risk-scan[docx]'`. Custom templates are supported. |
| GitLab Code Quality | `gl-code-quality-report.json` | Merge request widget on every GitLab tier |
| CycloneDX VEX | `report.vex.json` | Vulnerability status statements from reviewed exceptions |
| CycloneDX and SPDX | `sbom.cdx.json`, `sbom.spdx.json` | Software bill of materials |

## Policy and exceptions

A versioned policy file sets the severity threshold and gates for secrets, malicious packages, known exploited vulnerabilities, EPSS scores, denied licenses, per-severity counts and new findings only. By default unsuppressed review signals count (`include_review: true`); setting it to `false` leaves them in the report but excludes them from gates. A versioned exceptions file records reviewed findings as accepted, false positive or not affected, with a reviewer, reason, optional ticket and optional expiry. Source fingerprints survive unrelated line shifts. Expired and unmatched exceptions are reported. Credential exceptions require readable, unchanged source lines and the same project-specific `CRAB_CREDENTIAL_KEY` in each scan; see [credential identity and its limits](docs/integrations.md#credential-identity). A `--new-since` baseline counts only when it names the same repository URL and directory as the scan. See [integrations and policy](docs/integrations.md).

```sh
crab-risk-scan scan . --repository https://git.example.com/team/app --policy crab-policy.json --exceptions crab-exceptions.json --new-since main-report.json --epss epss.csv.gz --kev kev.json
```

`--service-map FILE` and `--codeowners FILE|auto` add the service and owners of every finding to the report, the Markdown summary and the CI console; `--ownership-root DIR` sets the checkout root for monorepo scans of a subdirectory. Ownership never changes fingerprints, exceptions or gates. See [ownership](docs/reporting.md#ownership).

## The CRAB ecosystem

| Feature | Name | Implemented |
|---|---|---|
| SAST | Claws | Runs or imports Bandit, Opengrep, ShellCheck and PSScriptAnalyzer, and imports any SARIF 2.1.0 producer |
| SCA and SBOM | Shell | Trivy and OSV-Scanner advisories with CVSS, CWE, fixed versions, EPSS and KEV, malicious-package detection, license policy, CycloneDX and SPDX inventories from Syft |
| Secrets | Sniffer | Gitleaks with severity per rule. Secret values, snippets and commit metadata are discarded. |
| IaC | Burrow | Dockerfile runtime-user and Compose service checks, plus Checkov resource findings |
| Container security | Exoskeleton | Docker and OCI image discovery, runtime-user checks and digest-scoped Trivy advisories |
| Rule engine | Pinch | Built-in source and container configuration checks, plus an Opengrep pack |
| Reporting | Crab Trap | Correlation, policy gates, exceptions, comparison and every report format above |

For offline container checks, install `crab-risk-scan[compose]` (included in the scanner image) and run
`crab-risk-scan scan ./checkout --engines none --image-archive ./image.oci.tar`.
See the [container detection rules and limits](docs/detection-rules.md). Omit the archive for source checks only. See [offline image discovery and scanning](docs/integrations.md#offline-image-discovery-and-archive-scanning) to require local images in CI or generate an image SBOM.

[Roadmap](docs/roadmap.md) · [Release decisions](docs/release-0.3.0.md) · [Architecture](docs/architecture.md) · [Integrations](docs/integrations.md) · [Reporting](docs/reporting.md) · [CI](docs/ci.md) · [Network policy](docs/network.md) · [Server](docs/server.md) · [API](docs/api.md) · [WebUI](docs/webui.md) · [Language coverage](docs/coverage.md) · [Contributor workflows](AGENTS.md) · [Software license](LICENSE) · [Documentation license](docs/LICENSE.md)

## License

Copyright 2026 Jarno Hurme.

- **Software:** Source code, executable examples, scripts, rules and configuration are licensed under the [Apache License 2.0](LICENSE).
- **Architecture and documentation:** Original project documentation, architecture descriptions and diagrams are licensed under the [Creative Commons Attribution 4.0 International (CC BY 4.0)](docs/LICENSE.md) license, except where otherwise noted.

Third-party material retains its applicable license and attribution notices. Previously granted license rights are unaffected.
