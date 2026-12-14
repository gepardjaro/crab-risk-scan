# Language coverage

Each row describes evidence CRAB can collect. A positive result identifies a reviewable construct or advisory. A clean result applies only to the selected rules, successfully parsed inputs and supplied engine reports.

Use the [detection rule reference](detection-rules.md) to look up an emitted ID, its trigger and its test evidence. The [XSS context map](detection-rules.md#xss-prevention-contexts) distinguishes sink warnings from traced flows and lists unassessed contexts.

| Language | Available evidence | Precision boundary |
|---|---|---|
| Python | Native TLS rule and Bandit JSON with confidence. Identical TLS call spans can correlate. Opengrep follows Flask `request.args.get(...)` through imported helpers to SQL text (the first positional argument of `.execute(...)`), to the URL of a `requests`, `httpx` or `urllib.request.urlopen` call, and to file paths that are opened, sent, written or deleted; see `crab-python-request-sql`, `crab-python-request-url` and `crab-python-request-path` in the [rule pack](../crab_risk_scan/opengrep-v1.yml). | The TLS rule matches the literal `ssl` name. For SQL, bound values alone are not sinks; choosing between fixed identifiers does not propagate request text. For URLs, query parameters and the request method are not sinks; sessions and redirects are not modeled. `Path` methods count only on paths built with `pathlib.Path`, `/` or `joinpath`. Path sanitizers are lexical: `secure_filename`, and `safe_join` under a literal or an upper-case module constant. A membership check that keeps using the request value does not clear it. Other request APIs and ORM sinks are not modeled. Dynamic dispatch can hide flows; non-database methods named `execute` can match. |
| JavaScript and TypeScript | Opengrep checks HTML sinks, browser input flows, dynamic DOM URL writes, Angular trust bypass, Lit raw HTML and shell command use. JSX/TSX cover React raw HTML and ordinary text controls. | Receiver types and framework behavior at runtime remain unresolved. See the [rule and context matrix](detection-rules.md#xss-prevention-contexts) for sources, sinks and sanitizer boundaries. |
| Jinja HTML | Native checks on `.j2`, `.jinja`, `.jinja2` locate raw output and context-specific encoding risks in attributes, URLs, scripts and styles. | Install the `templates` extra. Checks require standard delimiters and assume initial autoescaping. [Fixtures and limits](detection-rules.md#xss-prevention-contexts) |
| Rust | Opengrep matches explicit std::mem::transmute calls. OSV and Trivy ingest Cargo advisories. | Macros, aliases and other unsafe operations exceed the source rule. A conversion using from_bits is a clean fixture. |
| SQL | SQLFluff with fixed PostgreSQL dialect and raw text. Pinch flags GRANT on an explicitly named TABLE to the unquoted PUBLIC role. | Other dialects, implied table targets and application-built SQL need separate rules. A file the PostgreSQL lexer or parser cannot fully read (SQLite `PRAGMA`, MySQL backticks) makes `parser_coverage.sql` partial; statements SQLFluff recovers are still checked, but it often absorbs the rest of the file after a failure. Like a missing parser, this is an error (exit 2) only with `--engines all`. |
| Mojo | Experimental Tree-sitter rule locates direct external_call invocations, including subscripted forms. Severity is informational. | The pinned grammar accepts a subset of Mojo syntax. Error nodes yield incomplete coverage. Comments, strings and indirect FFI wrappers are outside this rule. |
| HTML | Native HTMLParser recognizes form action URLs starting with http://. Relative and HTTPS actions are clean. | Standalone markup only. Framework expression evaluation, script analysis and template source maps require separate engines. |
| Bash | ShellCheck JSON imports SC2046, SC2068, SC2086 and SC2294. Engine runs select shell-suffixed files and other files with a `sh`, `bash`, `dash` or `ksh` shebang, except extensions that name another language, data, documents, media or archives. | Selected argument-splitting and evaluation diagnostics. ShellCheck selects the dialect and handles quoting and here-documents. Report producer failures via the run manifest. |
| PowerShell | The scanner selects [eight pinned PSScriptAnalyzer rules](detection-rules.md#explicitly-selected-upstream-diagnostics). The [exporter](integrations.md#powershell-inputs) skips links and includes diagnostics suppressed in the script. It defaults to the plaintext-password rule when run directly without a rule list. | Live tests cover plaintext and SecureString parameters and inline suppression of `Invoke-Expression` findings. These syntax checks do not establish runtime invocation or remoting coverage. A supplied report can contain other upstream rule IDs. |
| Terraform | Checkov imports retain the check ID, framework, logical resource and line range. The live fixture compares open SSH ingress with a restricted CIDR. | Precision depends on Checkov's evaluations and available module/variable data. Unresolved deployment inputs do not imply deployed exposure. |
| Kubernetes | Offline Checkov (`3.2.495+crab.1`, upstream 3.2.495 checks) reports `CKV_K8S_21` on a ConfigMap in the default namespace. The [corrected ConfigMap](../tests/fixtures/checkov/corrected/configmap.yaml) produces zero Kubernetes findings. | Literal manifests only in this test; Helm templates were not rendered and no cluster was queried. |
| CloudFormation | The same engine reports `CKV_AWS_21` on an S3 bucket with suspended versioning. The [corrected template](../tests/fixtures/checkov/corrected/bucket.yaml) removes that finding. | This verifies the literal versioning property, not other bucket checks, unresolved parameters or deployed AWS state. |
| Dockerfile | Final explicit `USER` in `Dockerfile`, `Dockerfile.*` and `*.Dockerfile`; pinned Checkov findings retain their upstream IDs. | Neither a missing nor an unreadable final user is evidence of root. A final stage without `USER` inherits its base image's user, which CRAB does not resolve: `dockerfile_user_inherited` leaves the scope partial, without an error and without marking coverage incomplete. An unreadable final `USER`, such as `USER $APP_USER`, and any `<<` heredoc make the user unknown (`dockerfile_user_unknown`), so such a Dockerfile exits 2 ([rule details](detection-rules.md#docker-and-compose)). |
| Dockerfile build inputs (opt-in) | `--dockerfile-build-checks`: secret-like `ARG`/`ENV` names with and without literal values, BuildKit secret mounts per stage, `curl`/`wget` downloads piped or substituted into a shell or interpreter, `RUN` downloads without a recognized checksum or signature check, and `ADD` of HTTP(S) or Git sources without `--checksum` or a full commit pin. Multi-stage files, backslash and backtick continuations, exec form and `RUN` heredocs keep stage and line evidence ([fixtures](../tests/fixtures/dockerfile_build), [tests](../tests/test_dockerfile_build.py)). | Name-based heuristics: a secret under an unlisted name is missed and an unusual non-secret name can match. Verification counts anywhere in the same `RUN` and is not proven to cover the downloaded file; a check in a later `RUN` or a script is not followed. A check after `||`, or followed by `|| true` or `|| :`, does not count, but one whose failure is discarded another way (`|| echo`, `set +e`, `; true`) still does. A download inside `$(…)`, backticks or `<(…)` is seen only when `curl`/`wget` is the first word of the substitution. Shell quoting is not interpreted, so `;`, `|` or a command word inside a quoted string counts as shell syntax; aliases, functions and variable command words are not resolved, and command wrappers other than `sudo`, `env`, `xargs`, `nice`, `stdbuf`, `timeout`, `time`, `nohup`, `exec` and `command` (for example `ionice`, `chroot` or `su -c`) hide the command word. Not assessed: `ADD $URL`, `ONBUILD`, `git clone` and package-manager or interpreter downloads, `COPY`/`ADD` heredocs and heredocs run by a non-shell program. |
| Compose | Service-scoped privileged mode, Docker and runtime socket mounts, writable sensitive host paths, device passthrough and broad device cgroup rules, disabled seccomp, AppArmor or SELinux confinement, explicit root, host namespaces, explicit capability additions and administrative ports published on all interfaces, including values reached through YAML anchors, aliases and `<<` merge keys in the same file. A short-syntax source starting with `.`, `/`, `~`, a Windows drive or `\\` is a bind path, as in Compose. Opt-in `--compose-hardening` checks report missing `no-new-privileges`, read-only root filesystems and CPU or memory limits. | Requires the `compose` extra; without it, Compose files are skipped (see below). Checks declarations, not the result of interpolation or merging deployment files. Relative host paths are not resolved against the project directory. A merge source with a custom tag such as `!reset` stays unresolved. |
| Image discovery | Dockerfile stages, external COPY sources and Compose services retain line-level evidence in `image_targets`. | Dynamic values and heredoc bodies can remain unresolved. Use `--discover-images` to require local matches. |
| Docker and OCI archives | [Local exports](integrations.md#offline-image-discovery-and-archive-scanning) support Linux runtime-user checks, offline Trivy advisories and a single-image Syft SBOM, or [one Syft SBOM per scanned image](integrations.md#per-image-sbom-inventories-87) whose components link only that image's findings, with ambiguous arch variants recorded rather than linked. With `--image-platform`, each requested Linux platform of an OCI image index or Docker manifest list is checked as its own image ([multi-platform image indexes](integrations.md#multi-platform-image-indexes-86)). | Without `--image-platform`, an image index is unsupported; only one nested index level is read, and non-Linux platforms are not scanned. Zstd layers are unsupported. Image secret coverage is reported separately, and is unsupported unless [`--image-secrets`](integrations.md#offline-image-secret-review-76) is passed. |

`container_coverage` records the native Dockerfile, Compose and image configuration scopes separately
in JSON, and `dockerfile-build` when `--dockerfile-build-checks` is passed. `complete` with zero findings means evaluated; `skipped` means no applicable file or no archive
supplied; `partial` records why the scope could not be fully evaluated and sets exit 2 even when another
scope found a risk, except for `dockerfile_user_inherited` (below). Counts precede policy filtering. Checkov and Trivy keep their separate `imports` entries.
`parser_coverage` records the parser-backed SQL, Mojo and Jinja families the same way. `skipped` with
`parser_not_installed` or `grammar_not_configured` means applicable files were present but not read; it
fails the scan only with `--engines all`. Reports then say coverage is incomplete, SARIF adds a
`coverage/skipped` notification, the server's scan page lists the family under Coverage, and the server's
scan lists, project overview and dashboard mark the scan "coverage incomplete" (ScanSummary `coverage_complete`). Without the
`compose` extra, `container_coverage.compose` is `skipped` with `parser_not_installed` in the same way, with
the same report and SARIF treatment, and it fails the scan when Compose checks were explicitly requested
(`--compose-hardening`, `--discover-images`, or a custom `--compose-admin-ports` list other than `none` or the default list).
A Dockerfile whose final stage has no `USER` makes `container_coverage.dockerfile` `partial` with
`dockerfile_user_inherited`, whatever `--engines` selects. It records that CRAB did not resolve the base image's
user, but it is never an error, and reports, SARIF and the server do not mark coverage incomplete for it. The server's scan page lists
applicable container scopes under Coverage too; a policy pass there does not mean Compose was evaluated.
See the [rule catalog](detection-rules.md), [mixed scan/CI fixture](../tests/test_container_scan.py),
[live Checkov regression](../tests/test_live_infrastructure.py) and [network-isolated harness](../tests/deployment/smoke.py).

## Checkov framework coverage

`scan` records `imports[].frameworks` on Checkov inputs. Read the framework row, not just the engine exit status: one invocation can evaluate a manifest, skip a chart and encounter a parse error in another framework.

| Framework status | How to read it |
|---|---|
| `complete` | Checkov reported evaluated checks. `findings: 0` means none of those checks failed. Counts are Checkov failed checks before CRAB deduplication, rule filtering or exceptions. |
| `skipped` | No evaluated checks established for this framework. For example, `offline` means CRAB found `Chart.yaml` but did not invoke Helm because rendering may fetch dependencies. `not_reported` means the file types selected a runner but Checkov returned no block for it. Neither means zero findings. |
| `partial` or `failed` | Evaluation was incomplete or failed; consult `reason`. A count, when present, covers only observed checks. |

The [live scan and CI tests](../tests/test_live_engines.py) combine the [failing](../tests/fixtures/checkov/failing/) or [corrected](../tests/fixtures/checkov/corrected/) manifests with the [same chart](../tests/fixtures/checkov/chart/Chart.yaml). They check rule IDs, resources and lines in `scan`, and distinguish Kubernetes `complete` with zero findings from Helm `skipped` (`offline`) in a single CI job summary. Saved Checkov reports provide evidence only for named frameworks in the report; they cannot establish which runners CRAB would have selected.

The [report import tests](../tests/test_reports.py) cover quiet summaries, skipped checks, parsing errors, truncated inventory and contradictory counts. An empty `frameworks` list supplies no named evidence; it does not certify a clean scan.

## Offline milestone verification

The [offline deployment job](../.github/workflows/offline-deployment.yml) runs the installed `crab-risk-scan scan` and `crab-risk-scan ci` on each [fixture pair](../tests/deployment/milestone/) in the same prefetched scanner image, with `--network none`. Each pair's `expected.json` names the rule, finding kind, repository-relative path and start line; Checkov cases also name the framework and resource. Both JSON and SARIF must contain the positive location and omit the rule on the corrected input. Other Checkov findings can remain. External-engine pairs require a completed run of the pinned engine on both inputs; an empty report alone is not evidence.

To repeat the deployment check on a Linux Docker host, run `python3 tests/deployment/smoke.py /tmp/crab-offline-evidence` from the repository root with a **new** evidence directory. In CI, download the `offline-deployment-<arch>-<run_id>-<attempt>` artifact of each architecture: `qualification.json` identifies the image and run; `milestone/reports/<case>/<positive|corrected>/<scan|ci>/` contains the reports.

The [offline CI runs](https://github.com/jarhu/crab-risk-scan/actions/workflows/offline-deployment.yml) publish per-case reports. The [earlier run](https://github.com/jarhu/crab-risk-scan/actions/runs/46742801914) covers the original four pairs. The current matrix has ten pairs and 40 invocations.

| Paired fixtures | Required evidence in each public entry point |
|---|---|
| [Cross-file Python SQL flow](../tests/deployment/milestone/python-flow/expected.json) | Five ordered steps from `handler.py:5` to `database.py:2` in JSON and SARIF. The parameterized query removes the flow. |
| [Cross-file Python request URL flow](../tests/deployment/milestone/python-url-flow/expected.json) | Five ordered steps from `handler.py:7` to `fetcher.py:5` in JSON and SARIF. Passing the value only as a query parameter of a fixed URL removes the flow. |
| [Python request path flow](../tests/deployment/milestone/python-path-flow/expected.json) | Three ordered steps from `download.py:9` to `download.py:10` in JSON and SARIF. Serving the name with `send_from_directory` from a fixed directory removes the flow. |
| [Browser input to HTML or URL](../tests/deployment/milestone/browser-flow/expected.json) | Exact traces for six HTML writes and two URL writes. Each traced HTML sink appears once. Corrected inputs can still produce structural sink reviews. |
| [DOM and React raw HTML](../tests/deployment/milestone/dom-react/expected.json) | Existing review IDs at `preview.jsx:4` and `:8`. Text rendering removes them. |
| [Frameworks and DOM attributes](../tests/deployment/milestone/framework-html/expected.json) | Angular trust bypass, Lit raw HTML, srcdoc and event-handler attribute reviews. |
| [Jinja-only checkout](../tests/deployment/milestone/jinja-context/expected.json) | Native parser processed the template in both variants. Each positive has its expected source line and the corrected template clears the targeted rules. |
| [Python template configuration and APIs](../tests/deployment/milestone/bandit-templates/expected.json) | Bandit B701–B704 at lines 8, 9, 14 and 15. |
| [Mixed IaC](../tests/deployment/milestone/cloudformation/expected.json) | S3 bucket versioning and ConfigMap namespace findings clear after correction. Kubernetes reports zero findings, CloudFormation completes, and Helm is skipped offline in both variants. |
| [Kubernetes pod](../tests/deployment/milestone/kubernetes/expected.json) | CKV_K8S_22 on `pod.yaml:1`. The corrected filesystem setting clears that rule. |

## Cross-cutting coverage

Gitleaks rule IDs and redacted locations can be imported for any text format. Trivy image imports cover OS and language packages with an immutable manifest digest. Source manifests and images with the same package stay in distinct correlation scopes.

Syft inventories supported package metadata. Standalone SQL, shell and HTML files rarely establish package identity. Runtime downloads, PowerShell Gallery module resolution, Mojo-native packages and Terraform providers/modules each need usable catalog evidence. CycloneDX output is independent of the set of vulnerable packages.

[Trivy filesystem scans](integrations.md#engines) include development dependencies where supported. OSV-Scanner checks lockfiles even when listed in `.gitignore`. OSV's `targets` counts distinct lockfile paths with at least one versioned package, including clean ones. A `complete` run can still miss packages. Unpinned requirements may give no version to check ([#152](https://github.com/jarhu/crab-risk-scan/issues/152)), and parsers may omit a malformed lockfile ([#131](https://github.com/jarhu/crab-risk-scan/issues/131)). Opengrep may skip oversized or minified files without changing its import status ([#134](https://github.com/jarhu/crab-risk-scan/issues/134)).

Inventory components keep their name, version, package URL, licenses (`licenses[].license.id` or `name`, and `licenses[].expression`) and a `direct` flag. A direct edge from `metadata.component.bom-ref` gives `true`. A component reachable only through other dependencies gets `false`. A missing root, a disconnected component or a missing component reference gives `null` (unknown). Package URLs join findings to components through a canonical key: lowercase type, lowercase names for case-insensitive types, PyPI name normalization, and no qualifiers or subpath. Reports keep the original package URL.

Older reports may count disconnected components as transitive ([#129](https://github.com/jarhu/crab-risk-scan/issues/129)). Rescan to refresh those classifications. Manifest-to-package paths come from a caller-supplied CycloneDX dependency graph per manifest, with `scan --dependency-graph` or `remediation --inventory` ([dependency paths in scan reports](reporting.md#dependency-paths-in-scan-reports), [#42](https://github.com/jarhu/crab-risk-scan/issues/42)), or with `scan --derive-dependency-paths` from npm `package-lock.json`/`npm-shrinkwrap.json` (lockfile versions 2 and 3) and `Cargo.lock` in the checkout. Other ecosystems' lockfiles, Syft SBOMs and engine results yield no paths ([dependency paths from lockfiles](reporting.md#dependency-paths-from-lockfiles)). Static Python advisory reachability, from first-party calls to symbols named in a trusted metadata file, comes from `scan --advisory-symbols` ([dependency reachability](reporting.md#dependency-reachability-python), [#43](https://github.com/jarhu/crab-risk-scan/issues/43)); `not_observed` there is not proof of unreachability.

## Generic SARIF import

`--sarif` imports SARIF 2.1.0 from any producer, for example gosec, SpotBugs with FindSecBugs, Clang Static Analyzer, ESLint or CodeQL. Input is limited to 16 MiB and 100,000 results. Message text is never imported.

| Field | Source |
|---|---|
| Producer | `tool.driver.name`, lowercased and reduced to letters, digits, `.`, `_` and `-`. Fallback `sarif`. |
| Producer version | `tool.driver.version`, else `semanticVersion` |
| Severity | `properties.security-severity` of the result, then of the rule: 9 or more critical, 7 high, 4 medium, above 0 low, 0 info. Else `level`: error high, warning medium, note low, none info. Else the rule's `defaultConfiguration.level`. Else the SARIF default `warning`. |
| CWE | Rule and result tags such as `external/cwe/cwe-79`, `cwe-79` or `CWE-79`, rule `relationships` and result `taxa` that target the CWE taxonomy |
| Help URI | Rule `helpUri` |
| Category | `secrets` when a tag is `secret`, `secrets`, `credential` or `credentials`. `iac` for `iac`, `terraform`, `kubernetes`, `cloudformation`, `dockerfile`, `helm`, `arm`, `bicep` or `ansible`. Otherwise `sast`. |
| Location | First `physicalLocation`: a relative URI, a URI resolved through `originalUriBaseIds`, an artifact index, or a `file://` URI inside the target. Region start and end lines and columns. |

Results without a checkout location (remote URIs, files outside the target, no physical location) are skipped. Results of kind `pass` or `notApplicable` are skipped. A path with `..` rejects the report. `executionSuccessful: false` in any invocation marks the import partial, as does a result without a usable rule ID. Several runs in one file are supported. The import version is set only when all runs agree.

## Secrets severity

Gitleaks reports no severity. CRAB assigns one per rule ID and keeps `original_severity: unknown`. Every Gitleaks finding carries CWE-798.

| Rule IDs | Severity |
|---|---|
| `private-key`, `pkcs12-file`, `npm-access-token`, `pypi-upload-token`, `rubygems-api-token`, `nuget-api-key`, `dockerhub-pat`, `jfrog-api-key`, `jfrog-identity-token`, `openshift-user-token`, `kubernetes-secret-yaml` | critical |
| Prefixes `aws-`, `azure-`, `gcp-`, `alibaba-`, `digitalocean-`, `linode-`, `scalingo-`, `cloudflare-`, `heroku-`, `flyio-`, `github-`, `gitlab-`, `bitbucket-`, `hashicorp-`, `vault-`, `doppler-` | critical |
| `generic-api-key` | medium |
| Any other rule | high |

Policy files can override a rule's severity with `rules.severity`, for example `"gitleaks/generic-api-key": "low"`.

## Retained producer fields

| Producer | Retained fields |
|---|---|
| Bandit | `test_id`, severity, confidence, line range, byte offsets, `issue_cwe.id` as `cwe`, `more_info` as `help_uri` |
| Opengrep | `check_id`, severity, line and column span, `extra.metadata.cwe` normalized to `CWE-n`, the first http(s) URL in `metadata.references`, `source` or `shortlink` as `help_uri`. Bundled IDs are reviews except `crab-browser-html-flow` with a valid trace, which has kind `vulnerability`. |
| Gitleaks | Rule ID, file, line and column span. For engine and manifest inputs identifying 8.28.0, CRAB compensates for the preceding newline in later-line columns. Unversioned reports keep producer positions. Byte columns in multibyte text and the first line of a later scan fragment can still be approximate. Secret, match, fingerprint and commit metadata are discarded. |
| Checkov | Check ID, severity, framework, resource, line range, `guideline` as `help_uri`. Results of the `secrets` framework become `secrets` findings (module Sniffer, severity high when Checkov gives none). Their resource is dropped, because Checkov sets it to the SHA-1 of the secret. |
| ShellCheck | Code, level, span, `https://www.shellcheck.net/wiki/SC<code>` as `help_uri` |
| PSScriptAnalyzer | Rule name, severity, extent, the Microsoft Learn rule page for built-in `PS*` rules as `help_uri` |
| Trivy | Advisory, package, package URL, `CweIDs`, `CVSS` (the `nvd` V3 score and vector, else another vendor with a numeric score), the lowest newer `FixedVersion` for comparable SemVer or dotted numeric lists (prefer matching major and minor, omit ambiguous lists, preserve a single vendor-specific value and never order OS package revisions as SemVer, [#149](https://github.com/jarhu/crab-risk-scan/issues/149)), `PrimaryURL` as `help_uri` |
| OSV-Scanner | Advisory, aliases, package, package URL, `database_specific.severity`, `database_specific.cwe_ids`. A fixed version requires a matching package, ecosystem and supported `SEMVER` interval for the installed version; a Git commit is not a package upgrade. `MAL-*` advisories become `risk_type: malicious` with severity critical. |

`help_uri` values must use http or https, contain no whitespace or control characters and be at most 2048 characters. Other values are dropped. Built-in rules carry their CWE: CRAB-PY-001 CWE-295, CRAB-CTR-001 CWE-250, CRAB-HTML-001 CWE-319, CRAB-SQL-001 CWE-732, CRAB-BUILD-001 CWE-522, CRAB-BUILD-002 CWE-798, and CRAB-BUILD-003 and 004 CWE-494.

Source fingerprints use the producer, rule, path, flagged content, occurrence and rule-specific identity so unrelated line shifts do not change them. Credential findings (all `secrets` findings, Bandit B105, B106 and B107, and `crab/CRAB-BUILD-002`) require a project-scoped `CRAB_CREDENTIAL_KEY` and exact, readable flagged lines to carry an exception across scans. A changed credential or rotated key requires review. If credentials remain for the producer and the original key is missing or different, the older keyed occurrence stays unverified ([#195](https://github.com/jarhu/crab-risk-scan/issues/195)). Without reliable evidence, the tracking fingerprint cannot suppress a finding or mark it unchanged under a new-only gate. See the [key and migration instructions](roadmap.md#upgrading-stored-scans-and-exceptions).

Image reference policy (opt-in): evaluates static Dockerfile FROM/external COPY and Compose image inventory against digest and source allowlists. Dynamic build/deployment overrides and registry content authenticity are not established. Unknown or incomplete discovery is partial.

Image secret review (opt-in): verified regular file content, image configuration and history, including observed deleted/overwritten layer content. Separate coverage is reported; file/aggregate bounds, unknown metadata and unsupported layer formats never establish complete coverage. Does not follow symlinks or decode arbitrary nested archives.

Image signature and provenance policy (opt-in, `image-trust` extra): verifies local Sigstore bundles offline against an operator trusted root and pinned keys and reads BuildKit provenance from verified OCI archives, per image digest. `container_coverage["image-trust"]` counts evaluated images, findings, undetermined reasons and `unbound` bundles (evidence for no scanned image). Docker save archives, missing trust material and unsupported bundles are undetermined, never satisfied. No revocation, TUF refresh or registry lookup; key bundles' log entries are not verified.

[Fixture and integration tests](../tests/) · [Producer formats, parsing dependencies and examples](integrations.md) · [Open gaps](roadmap.md#later) · [Release evidence](release-0.3.0.md) · [SARIF specification](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
