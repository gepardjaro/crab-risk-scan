# Gap analysis: CRAB versus SonarQube paid plans

Reviewed on 20 November 2026 against commit `372f4dd` (v0.2.0). The baseline is SonarQube Server 2026.5 Developer, Enterprise and Data Center, the Advanced Security add-on, and SonarQube Cloud Team and Enterprise. Sources: [editions matrix](https://docs.sonarsource.com/sonarqube-server/discovering/sonarqube-server-editions), [Server pricing](https://www.sonarsource.com/plans-and-pricing/sonarqube/), [Advanced Security](https://docs.sonarsource.com/sonarqube-server/advanced-security/introduction), [dependency risks](https://docs.sonarsource.com/sonarqube-server/advanced-security/reviewing-and-fixing-dependency-risks.md) and [Cloud plans](https://docs.sonarsource.com/sonarqube-cloud/administering-sonarcloud/managing-subscription/subscription-plans).

Sections 1–6 are the historical 0.2.0 assessment, not current behavior. At that commit 21 tests ran on Windows with Python 3.14; six tests requiring external scanners were skipped. For the 0.3.0 candidate, see [current coverage](#7-status-in-030) and the [release decision](release-0.3.0.md).

## 1. Planned features that are still missing

The roadmap lived in commit `3e89065` (`docs/coverage.md` and the milestones in `docs/architecture.md`). Commit `a5ffe8a` removed it. Three references still point to it: the README "Implemented or planned" column, `AGENTS.md` and `.agents/skills/integrate-report/SKILL.md`.

| Planned item | Status | Evidence |
|---|---|---|
| Python source and sink rules in the Opengrep pack | Missing | `opengrep-v1.yml` covers JavaScript, TypeScript and Rust only |
| Python fixtures for aliased or rebound `ssl` names | Missing | `rules.py` matches the literal `ssl` name |
| JavaScript workspace package deduplication fixture | Untested | No fixture |
| Separate TypeScript framework and cross-file coverage records | Missing | The report has no such field |
| Rust unsafe and FFI rules, advisory counts per module | Missing | The pack contains `transmute` only |
| SQL injection rules in host languages | Missing | Only `CRAB-SQL-001` (GRANT to PUBLIC) |
| Mojo Python-interop inventory | Missing | None |
| HTML templates, inline scripts and host-file mapping | Missing | Standalone markup only |
| Bash Opengrep rules and here-document, shebang-only and intentional-splitting fixtures | Missing | Four ShellCheck codes and one live fixture |
| PowerShell dynamic invocation and remoting | Missing | The exporter selects one rule |
| Terraform provider field, explicit unknown status for unresolved modules and variables, Kubernetes | Missing or untested | Terraform fixtures only |
| Inventory gaps for missing catalogers, Terraform module, PowerShell Gallery and Mojo identities | Missing | `package_url()` knows npm, PyPI and Cargo |
| Machine-readable rule-pack metadata | Partial | Prose in `coverage.md` only |
| Curated cross-engine mappings | Partial | One pair in `SOURCE_EQUIVALENTS` |
| Producer version required for every input | Partial | Enforced only through `--run-manifest` |
| Package URL joins | Fragile | Exact string comparison without qualifier or PyPI name normalization |

## 2. Reproduced defects

| Probe | Observed result |
|---|---|
| Suppress a finding, insert one line above it and run again | The fingerprint changes, the suppression is lost and the exit status changes from 0 to 1 |
| Gitleaks `aws-access-token` finding with `--fail-on high` | Severity `unknown`, exit status 0 |
| Trivy finding with `CVSS`, `CweIDs` and `FixedVersion` | None of these fields is retained |
| OSV malicious-package advisory `MAL-*` | Severity `unknown` |
| CycloneDX inventory with `licenses` and `dependencies` | Only name, version and package URL are retained |
| SARIF output | No `tool.driver.rules`, no `security-severity`, secrets use level `note`, no columns or revision |

## 3. Paid SonarQube features and the work CRAB needs

Priority scale: **P0** fixes correctness or an adoption blocker, **P1** high-value parity, **P2** medium value, **P3** optional.

### Code security

| SonarQube feature (tier) | CRAB at the reviewed commit | Work to build | Priority |
|---|---|---|---|
| 40 or 48 languages (Developer or Enterprise) | About 10 languages with one to four rules each | Generic SARIF 2.1.0 importer for gosec, SpotBugs with FindSecBugs, Clang Static Analyzer, ESLint and a user's own CodeQL results | P0 |
| Secrets detection and custom patterns (Developer or Enterprise) | Gitleaks import. Custom Gitleaks configurations already work. | Severity per Gitleaks rule ID, `gitleaks git` mode for history, optional TruffleHog verification that is disabled by default | P0 |
| Cross-file injection (taint) analysis (Developer) | Pattern matching only | Opengrep taint rules with `taint_interfile: true`, run with `--enable-interfile`. The pinned Opengrep 2.0.0 binary [ships this capability](https://github.com/opengrep/opengrep/releases). Export data-flow paths as SARIF `codeFlows`. Start with Python, JavaScript and TypeScript. | P1 |
| IaC breadth: CloudFormation, Kubernetes and Helm, ARM and Bicep, Ansible, GitHub Actions | Checkov tested on Terraform only | Fixtures for each Checkov framework, zizmor for GitHub Actions, equivalence pairs such as `CRAB-CTR-001` and `CKV_DOCKER_8` | P1 |
| Security hotspots versus vulnerabilities (used by quality gates) | Review rules fail the gate like vulnerabilities | A `kind: review` category left out of the default gate | P1 |
| Custom security-engine configuration (Enterprise) | Trusted external rule packs | Source, sink and sanitizer template with an `opengrep --test` harness | P2 |

### Dependencies and supply chain

Advanced Security requires SonarQube Server Enterprise or higher. On SonarQube Cloud it is a separate subscription for Team or Enterprise.

| SonarQube feature | CRAB at the reviewed commit | Work to build | Priority |
|---|---|---|---|
| CVSS, CWE and fixed versions | Dropped | Retain `CVSS`, `CweIDs`, `FixedVersion` and GitHub advisory `cwe_ids` | P0 |
| Malicious packages always rated Blocker | Severity `unknown` | Treat every `MAL-*` advisory as a critical malicious-package risk | P0 |
| EPSS (exploit probability) and CISA KEV (known exploited) severity | None | Load dated EPSS and KEV files offline, with an optional SonarQube-style severity ladder | P1 |
| License policy | Ignored | Allow and deny policy over SPDX license expressions, or import `osv-scanner --licenses` | P1 |
| Direct and transitive dependency chains | The CycloneDX `dependencies` graph is ignored | Build chains from the CycloneDX graph | P1 |
| VEX export with justifications | Reviewer and reason only | CycloneDX VEX or OpenVEX generated from the baseline | P1 |
| SPDX and XML inventories | CycloneDX JSON only | Pass through the other Syft output formats | P2 |
| Reachability analysis | None | Import govulncheck or OSV-Scanner call-analysis results | P3 |

### CI and developer workflow

| SonarQube feature | CRAB at the reviewed commit | Work to build | Priority |
|---|---|---|---|
| Issue lifecycle: Accepted, Safe, False positive, reopen | Exact-fingerprint suppressions | Fingerprints that do not depend on line numbers. Baseline v2 with VEX-compatible statuses, expiry date, ticket link and a report of stale entries. | P0 |
| Security alerts in GitHub and GitLab (Server Developer, Cloud Enterprise) | Minimal SARIF | `rules[]` with help text, `security` and `cwe` tags and `properties.security-severity`, plus provenance and run identity. [GitLab SARIF ingestion](https://docs.gitlab.com/user/application_security/detect/sarif/) requires `rules[].id` and a job that exits 0, so the reviewed SARIF output is likely to be dropped (inferred, not tested). Also emit GitLab Code Quality JSON, which works on [GitLab Free](https://docs.gitlab.com/ci/testing/code_quality.html). | P0 |
| Pull request and branch analysis, merge blocking (Developer) | Exit statuses only | GitHub Action, GitLab template and pre-commit hook built on a container image with pinned scanners that writes the run manifest. Bitbucket and Azure DevOps later. | P0 |
| Quality gate on new findings only | None | `--new-since BASE.json` with a Markdown summary for the pull request | P1 |
| Custom quality gates and prioritized rules (Developer or Enterprise) | One severity threshold | Policy file with conditions on KEV, available fixes, licenses, new findings, counts and must-fix rules | P1 |
| Quality profiles (Developer) | None | Enable or disable rules and override severities | P1 |
| Monorepo support (Enterprise) | One snapshot per run | Subproject map with CODEOWNERS ownership | P2 |
| MCP server and IDE integration (Developer) | None | Read-only MCP server over the report | P3 |

### Governance and reporting

| SonarQube feature (Enterprise) | CRAB at the reviewed commit | Work to build | Priority |
|---|---|---|---|
| Portfolios, dashboards and history | Stateless | Export to DefectDojo and OWASP Dependency-Track instead of building a server | P1 |
| Compliance reports: OWASP Top 10, ASVS, CWE Top 25, PCI DSS, STIG, OWASP LLM Top 10, MASVS, EU CRA | CWE data is discarded | Versioned mappings from CWE to each standard, a static HTML report and a CRA bundle with SBOM, VEX and findings. CRA reporting obligations have applied since 11 September 2026 ([European Commission](https://digital-strategy.ec.europa.eu/en/policies/cra-summary)). | P2 |
| Regulatory and PDF reports, audit logs | None | Signed reports and attestations with Sigstore or in-toto | P3 |

### Non-goals

- Code-quality metrics: bugs, code smells, coverage, duplication and technical debt.
- Architecture analysis and MISRA.
- Advanced SAST inside dependency code.
- AI CodeFix and the SonarQube agent products (Remediation Agent, Hunter Agent, Sonar Vortex).
- Server administration: SAML, SCIM, high availability and Data Center.
- Jira and Slack integrations. DefectDojo covers Jira.
- Legacy languages: COBOL, ABAP, RPG, PL/I, JCL, VB6, Apex, Gosu and DataWeave.

### Open-source adoption blockers without a SonarQube equivalent

- No PyPI release.
- The version is hard-coded in both `pyproject.toml` and `reporting.py`.
- No published JSON Schemas for the report, baseline and run manifest.
- CI runs on Linux only.
- The roadmap document was removed.

## 4. Build order

```mermaid
flowchart LR
  FP["Line-independent fingerprints + baseline v2"] --> DIFF["New-findings PR gating"]
  FP --> VEX["VEX export"]
  FP --> GATE["Policy-as-code gates"]
  DATA["Keep CVSS / CWE / fixed version / MAL"] --> SARIF["Richer SARIF"]
  DATA --> GATE
  DATA --> COMP["OWASP / CWE views"]
  PKG["PyPI + pinned-scanner image + Action"] --> DIFF
  IMP["Generic SARIF import"] --> LANG["More languages"]
  TAINT["Opengrep taint rules"] --> SARIF
```

## 5. Licensing cautions

- **CodeQL:** proprietary terms that permit free use only on open-source code under an approved license. Import its results and never bundle it.
- **Semgrep and Opengrep rules:** the Semgrep registry rules moved to a restrictive license in December 2024. The `opengrep-rules` fork is LGPL-2.1 with a [Commons Clause](https://raw.githubusercontent.com/opengrep/opengrep-rules/main/LICENSE) that forbids selling, and it is labelled for research, testing and benchmarking. CRAB should write its own Apache-2.0 rules.
- **TruffleHog (AGPL) and hadolint (GPL):** acceptable when CRAB only reads their output from a separate process. TruffleHog verification authenticates with the secrets it found, so keep it disabled by default.

## 6. Review method

The findings were checked against the repository source, local CLI probes and the primary documentation linked above. An independent model review of the draft was folded in:

- **Accepted:** stable finding identity first, retained producer data as P0 ahead of EPSS, KEV and compliance views, secret severity per Gitleaks rule, GitLab Code Quality output for Free-tier projects, `security-severity` on `rules[]`, the CodeQL and TruffleHog cautions and package URL normalization.
- **Rejected:** "Opengrep cross-file taint is unverified", because the Opengrep 2.0.0 release notes and documentation confirm it, and "`opengrep-rules` is plain LGPL", because its license adds a Commons Clause.

## 7. Status in 0.3.0

The [0.3.0 decision record](release-0.3.0.md) separates merged fixes and passing tests from release qualification. The following coverage applies to the inputs and producers exercised at the assessed commit; a green scan does not establish that an entire language, framework or repository is safe. [Language coverage](coverage.md) lists each language's evidence and precision boundary.

| Area | Measured behavior and limits |
|---|---|
| Source and IaC | Live fixtures with the pinned engines cover Opengrep's JS, TS/TSX and Rust rules and its one interfile taint rule, `crab-python-request-sql` (Flask request input reaching SQL text in another file); Bandit and ShellCheck; Checkov's Terraform, Dockerfile, Kubernetes (`CKV_K8S_21`) and CloudFormation (`CKV_AWS_21`) findings with per-framework coverage, Helm reported as skipped offline; PSScriptAnalyzer and redacted Gitleaks results. Checkov also selects ARM, Bicep and GitHub Actions by file type, but none of them has a live fixture; Helm rendering requires `--online`. In the scanner image, with `--network none`, four fixture pairs (Bandit templates, CloudFormation, DOM/React, Kubernetes) pass through the installed `scan` and `ci`. |
| Parsers and rules | The live parser gate covers matching, clean and malformed PostgreSQL and Mojo inputs with the pinned optional parsers. Apart from `crab-python-request-sql`, the bundled rules are pattern matches, not taint or reachability analysis. The live test checks the source and sink in Opengrep's native trace; the JSON `data_flow` and SARIF `codeFlows` conversion is verified on a saved trace, not on a live interfile scan in the scanner image. Section 1's broader language rules, identity catalogers and framework fixtures are not implied by these tests. |
| Container configuration | Native checks for the final Dockerfile `USER`, Compose privileged mode, socket mounts, host namespaces and added capabilities, and the runtime user, packages (Trivy) and inventory (Syft) of an image from a `docker save` or OCI export, each scope recorded in `container_coverage`; a partially evaluated scope gives exit 2. The checks run offline in the scanner image during qualification. Registries, daemons and deployed state are not inspected. |
| Policy | Schema-3 findings distinguish review signals from vulnerabilities. **`include_review` defaults to `true`: unsuppressed review findings gate.** Set it to `false` to report them without gating. The default severity threshold (`unknown`) includes every severity; `--fail-on none` disables only the severity threshold, not the independent gates or incomplete-coverage exit 2. |
| Comparison and exceptions | Content-based fingerprints survive unrelated line shifts. Expired exceptions stop suppressing; unmatched ones are stale. A credential needs keyed, unchanged source evidence for exception carryover. A baseline from another target or repository leaves every finding new. Since the fixes after `b045ebc`, so does a baseline when the scan names no repository URL; that change awaits the final release rehearsal. Missing results without comparable target and producer coverage are `unverified`, not `fixed`. |
| Dependencies and inventory | Live Trivy and OSV-Scanner fixtures use prepared databases. Adapters keep supported CVSS, CWE, fixed release, secret severity and malicious-package data; OSV upgrade advice requires a matching SemVer interval. Syft emits CycloneDX and SPDX. Canonical package URLs join findings to components; a direct-dependency flag is **not** a dependency-chain or reachability proof. Offline EPSS/KEV and license policy are supported. |
| Offline installation | Both `engines install` and `db update` need connected staging. Binaries/modules and pip wheels have pinned hashes; Checkov is a [downstream build](integrations.md#installing-engines) of 3.2.495 that declares the locked asteval 1.0.9, and release qualification runs `pip check` in every pip environment. Databases need a separately recorded snapshot: each scanner image architecture carries its own, so record both. Transfer the full cache and runtime, use `--cache-dir` or `CRAB_CACHE_DIR`, and check `imports`: `auto` can skip an absent engine without failing. A missing required database for an installed applicable engine gives exit 2. [Preparation instructions](integrations.md#offline-databases). |
| Reporting and operations | The upstream Test run exercises schema-3 JSON, SARIF, Code Quality, VEX and document renderers, the installed wheel and WebUI. CI templates and server dashboards are implemented; synthetic tests do not attest a production GitLab/GitHub ingestion or a published package. |

Still open: the [later roadmap](roadmap.md#later), including further taint packs, reachability, monorepo subprojects, signed report attestations and OWASP/PCI/CRA mappings. No PDF or regulatory qualification is claimed. Release qualification, registry publication and post-publication offline checks are tracked separately in [issue #10](https://github.com/jarhu/crab-risk-scan/issues/10).

[Language coverage](coverage.md) · [Architecture](architecture.md) · [Integrations](integrations.md)
