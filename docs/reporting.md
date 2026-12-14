# Report formats

Use `scan`, `report` and `ci` to export a schema-3 scan in the formats below. Pick the report format with `--format` or the output file name. For a worklist grouped by dependency change rather than finding, use the separate [offline remediation command](#dependency-remediation-worklist).

`report` and `gate` check a saved report against the bundled [report schema](../crab_risk_scan/schemas/report-v3.schema.json) before rendering or re-evaluating it, with the standard library only. They also refuse finding evidence that the schema leaves optional but the outputs read, such as an `image_secret` without `image_digest`, and saved exception `expires` values that are not calendar dates. A refused report exits 2 with one line on stderr, and no output file is written or replaced. For a schema mismatch or missing evidence the line names the JSON path and the schema keyword or missing field, never a value, for example `crab-risk-scan report: error: cannot read report.json: report does not match schema 3 at /findings/0 (required)`. Other refusals keep their messages, such as `expected a schema 3 CRAB report` or `invalid image inventory`.

For a tested walkthrough from an incoming report to a reviewed disposition, with exception review, scan comparison and exports for engineers and management, follow the [security-team triage guide](guides/security-teams.md). This page is the reference for the formats and templates it uses.

| Format | File name | Content | Template |
|---|---|---|---|
| json | `*.json` | The schema-3 report, unchanged | none |
| sarif | `*.sarif`, `*.sarif.json` | SARIF 2.1.0 with rule metadata, suppressions and provenance | none |
| markdown | `*.md`, `*.markdown` | GitHub-flavoured report | technical, executive |
| html | `*.html`, `*.htm` | One self-contained file with filter, sort and search | technical, executive |
| csv | `*.csv` | One row per finding | none |
| docx | `*.docx` | Word document; needs the `docx` extra | technical, executive, custom `.docx` |
| codequality | `*.codequality.json`, `gl-code-quality-report.json` | GitLab Code Quality JSON | none |
| vex | `*.vex.json` | CycloneDX 1.6 VEX for dependency and container vulnerabilities | none |
| CycloneDX SBOM | `*.cdx.json` | Inventory generated with `--sbom` or `--image-sbom`; `sbom-image-<digest>.cdx.json` per image with [per-image `--image-sbom`](integrations.md#per-image-sbom-inventories-87) | none |
| SPDX SBOM | `*.spdx.json` | Inventory generated with `--sbom` or `--image-sbom`; `sbom-image-<digest>.spdx.json` per image with per-image `--image-sbom` | none |

The report renderers are deterministic for the same report, template and generation time. The CLI supplies the current render time for Markdown, HTML, DOCX and VEX. Without a time, DOCX core properties and archive entries use 1980-01-01. Raw Syft inventories are not guaranteed to be byte-identical across scans: CycloneDX serial numbers, timestamps and root IDs, and SPDX namespaces and creation times, can vary.

Server downloads apply the project's current triage to finding states but retain the scan's stored policy result; a download does not rerun the gate. Its generation time is the download's render time, not the scan time. See [server reporting](server.md).

## Shared content

The standard human-readable reports use the same summary model. Schema-3 correlation groups link observations; they do not deduplicate the policy gates or per-finding exports. See [#132](https://github.com/jarhu/crab-risk-scan/issues/132).

| Element | Rule |
|---|---|
| Counts | Open (unsuppressed) findings by severity, category and kind |
| Policy status | `incomplete` when the report has errors, else `passed` or `failed` |
| Coverage | One row per import with the findings that cite it; Checkov also lists [framework status and observed counts](coverage.md#checkov-framework-coverage) |
| Prioritization | KEV and malicious findings first, then severity, EPSS score and CVSS score |
| Titles | `<advisory> in <package> <version>`, `Malicious package ...`, `Denied license ...`, or `producer/rule` |
| Recommendations | Written by CRAB per category and signal; producer descriptions are never used |

Posture rating, first match wins:

| Rating | Condition |
|---|---|
| Critical | An open finding is critical, is listed in CISA KEV or is a malicious package |
| High | An open finding is high severity |
| Moderate | An open finding is medium or of unknown severity |
| Low | Open findings are low or informational only |
| Minimal | No open findings |

When a scanner or framework was skipped for a reason other than `not_applicable`, failed or ran partially, or the report has errors, the rating is a lower bound and the report says so. A scanner skipped as `not_applicable` had nothing to scan and leaves coverage complete.

## Templates

`--template technical` is the default. `--template executive` produces a short summary: posture, key metrics, top risks, recommendations and policy. A `.docx` path selects a custom DOCX template.

The executive HTML embeds only the summary data it shows, with no finding locations, fingerprints, errors, coverage rows or inventory. The technical HTML embeds the data behind its page: every finding, coverage, comparison, exceptions, errors, an inventory summary and any policy profiles. Only the JSON report has every field.

| Template | Markdown and HTML | DOCX |
|---|---|---|
| technical | Metadata, policy banner, severity and category tables, coverage, image platforms (Markdown only, when the scan used `--image-platform`), comparison, prioritized findings, recommendations, findings by category, exceptions, expired and stale exceptions, errors, inventory and licenses | Cover, executive summary, scope and coverage, policy, findings by severity, detailed findings, exceptions, methodology appendix |
| executive | Posture, key metrics, top 10 risks, recommendations, policy | The same, with a cover block |

`render` rejects an executive template for machine formats and a `.docx` template for anything but DOCX. With several outputs, `write_outputs` applies the template only to the formats that support it.

The DOCX technical report details the first 200 findings by risk and lists the rest in one table. The JSON report has every field.

## Custom DOCX templates

Install the extra first: `pip install 'crab-risk-scan[docx]'`. Without it, DOCX output fails with that instruction.

1. Create a document in Word with your cover, styles, header and footer.
2. Add placeholders anywhere in the body, tables, headers or footers.
3. Add a paragraph whose only text is `{{CRAB_REPORT}}` where the report content goes.
4. Render: `crab-risk-scan report report.json --output report.docx --template brand.docx`.

| Placeholder | Value |
|---|---|
| `{{TARGET}}` | Scanned directory name |
| `{{REVISION}}` | Revision, or `not recorded` |
| `{{BRANCH}}` | Branch, or `not recorded` |
| `{{DATE}}` | Date of the generation time (`YYYY-MM-DD`), or `not recorded` |
| `{{TOOL_VERSION}}` | CRAB version |

- Placeholders split across runs are merged into the first run of the paragraph, which keeps that run's formatting.
- Placeholders are replaced before the report content is inserted, so finding text is never substituted.
- Without a `{{CRAB_REPORT}}` paragraph, the content is appended at the end.
- Content uses the template's `Heading 1-3`, `List Bullet`, `List Number` and `Light Grid Accent 1` or `Table Grid` styles when they exist, and plain formatting otherwise.
- Templates larger than 25 MiB, expanding beyond 100 MiB or 2000 parts, or that python-docx cannot open are rejected.
- Templates with macros (`vbaProject.bin`), ActiveX controls or embedded objects are rejected, and so are external relationships other than hyperlinks. External templates, frames and images load when a document opens, which would turn every generated report into a beacon or, with a UNC target, an NTLM credential leak.

## SARIF details

| Field | Value |
|---|---|
| `tool.driver` | `CRAB`, `version` and `semanticVersion` from the report |
| `rules[].id` | `producer/rule`; every result has `ruleId` and `ruleIndex` |
| `rules[].properties.tags` | `security`, the category, `cve-YYYY-N`, `external/cwe/cwe-N` and `cwe-N`, at most 10 |
| `rules[].properties.security-severity` | The highest CVSS score in the rule's severity band, else critical 9.5, high 8.0, medium 5.5, unknown 5.0, low 3.0, info 1.0 |
| `level` | critical and high `error`, medium and unknown `warning`, low and info `note` |
| `partialFingerprints` | `crab/v2`: the CRAB fingerprint |
| `codeFlows` | When an Opengrep finding has `data_flow`, one thread flow contains those locations in the same order |
| `suppressions` | `external`, `accepted`, the exception reason as justification, and `exceptionStatus` in properties |
| `versionControlProvenance` | When the report has a repository and a revision |
| `automationDetails.id` | `crab-risk-scan/` |
| `invocations` | `executionSuccessful` is false when the report has errors; errors and skipped scanners become notifications |

In CRAB JSON, `findings[].data_flow` starts at the source, follows the intermediate steps reported by the engine, and ends at the sink. Each step contains only a repository-relative `path` and a one-based `line`; repeated locations are kept. Findings without a trace omit the field. Existing schema-3 reports need no migration.

When loading a saved report, `crab-risk-scan report` rejects malformed `data_flow` evidence before writing any output. It does not repair paths or forward extra fields such as source snippets.

Findings without a checkout location are image-internal packages and inventory license findings. GitHub rejects the whole SARIF file when one result lacks a physical location ([codeql-action#1738](https://github.com/github/codeql-action/issues/1738)), and GitLab drops such results. CRAB therefore gives them a synthetic, repository-relative location:

| Finding | `artifactLocation.uri` |
|---|---|
| Image package | `crab-image/sha256-<digest>/<ecosystem>/<name>/<version>` |
| Inventory package | `crab-inventory/<ecosystem>/<name>/<version>` |

The region is line 1. A `logicalLocations` entry names the package and its purl, prefixed with the image digest. `properties.syntheticLocation` is `true`. Results with a checkout file but no line also use line 1 and carry `properties.lineUnknown`.

| Consumer | Behaviour for synthetic locations |
|---|---|
| GitHub code scanning | Accepts the file and shows an alert on a path that does not exist in the repository. The alert cannot annotate a pull request diff. |
| GitLab SARIF ingestion (Ultimate) | Ingests the finding with the synthetic path. The package segment keeps identities distinct, because GitLab builds finding identity from file, start line and end line. |
| GitLab Code Quality | Excludes them; Code Quality needs a file in the merge request |

## Image inventories

With [per-image `--image-sbom`](integrations.md#per-image-sbom-inventories-87), each complete `image_inventories` row holds the components of one image's CycloneDX document, and findings are linked within that image only.

- **Scope.** A finding is linked only to components of the row whose `image_digest` equals its own. The same package in two images gives two findings, each linked to its own image's component; a finding is never linked to another image.
- **Join.** Components and findings join on the package URL without qualifiers or subpath, plus the version. When the candidates are one package identity, every candidate is linked without comparing qualifiers, as for the checkout inventory. When they are several (the same package in several arch variants), only the `arch`, `type` and `classifier` qualifiers may break the tie, comparing names both sides carry. This also holds when the recorded version spells the PURL's version differently, as a Debian epoch does (`1:1.2.13` for `@1.2.13?epoch=1`). `distro` is never compared: Trivy writes `distro=debian-12.4` where Syft writes `distro=debian-12`.
- **No candidate left.** When the tie-break rules out every candidate, for example an `arch=arm64` finding against `amd64` and `i386` components, the finding is not linked and counts in `correlation.unmatched`; no component lists it.
- **Ambiguity.** A tie that remains is not linked: the finding's `inventory_components` stays empty, its fingerprint is listed in the row's `ambiguous_findings` and in `ambiguous_observations` of every candidate component, and it counts in `correlation.ambiguous`. `correlation` also counts `matched` and `unmatched` findings of that image; license findings are not counted.
- **Licenses.** A policy with `licenses` produces license findings for each image inventory, with the image digest in the fingerprint as for the single-image SBOM, so existing exceptions keep matching. `gate` with the same policy recomputes the same findings and links.

`remediation --images` groups image package advisories across images and shows each image's join status ([image packages](#image-packages)). `gate`, `report` and `remediation` refuse a saved report whose `image_inventories` rows are malformed, with exit 2. `gate` and `report` name `invalid image inventory` for a row that re-evaluation cannot read, such as a duplicate digest or a component without a version, and otherwise the JSON path of the first schema mismatch; `remediation` keeps its generic message. The technical Markdown, HTML, DOCX, CSV and SARIF reports do not list image inventories; the JSON report and the CI summary do.

## Image trust

With [`--image-trust-policy`](integrations.md#offline-image-signature-and-provenance-verification-89), each scanned `image_archives` row has `trust` and the report has `container_coverage["image-trust"]` (with an `unbound` count of bundles that are evidence for no scanned image). `schema_version` stays 3.

| Field | Content |
|---|---|
| `trust.verdict` | `satisfied`, `not_satisfied` or `undetermined`, over the required checks |
| `trust.policy_sha256` | SHA-256 of the policy file |
| `trust.signature`, `trust.provenance` | `{required, outcome, reason}` for each configured check; `outcome` is `verified`, `not_satisfied` or `undetermined` |
| `trust.evidence[]` | `source` (`bundle-N`, the N-th `--image-trust-bundle`, or `archive`), `kind`, `status`, `reason`, `predicate` (`cosign-sign-v1`, `message-signature`, `slsa-v1`, `slsa-v0.2`), `signer` (`{"policy_index": N}`, `{"key_sha256": HEX}` or null), `bound` (`manifest` or `index`) and, for provenance, `subject` and `builder` |
| Finding `image_trust` | `{check, outcome: not_satisfied, reason}` on `CRAB-IMGTRUST-001` to `-004` |

Identities, issuers, builder IDs, build types, certificates, statements and bundle bytes never reach any report format, SARIF or the CI console, which prints one `Image trust:` line per image. Policy v1 `gates.image_trust: true` counts `not_satisfied` images as violation `image_trust` whatever `fail_on`, exceptions or disabled rules do to the findings, and adds error `image_trust_coverage_missing` when an image has no determinate verdict. `gate` recomputes it from the saved report.

## Dependency remediation worklist

Render a saved report offline, without running a scanner or resolving a package. Stage the `remediation` extra before going offline (`python -m pip install '.[remediation]'` from this checkout). The scanner image includes it.

```sh
crab-risk-scan remediation report.json --output work.json
crab-risk-scan remediation report.json --format markdown \
  --inventory services/api/package-lock.json api.cdx.json --output work.md
```

`--format json` (default) writes the [remediation v1 document](../crab_risk_scan/schemas/remediation-v1.schema.json); `markdown` writes a readable worklist. Both validate the input against the bundled report schema before exporting. Use stdout or choose `--output` distinct from the report and every input inventory. Exit `0` means the export succeeded, **not** that the policy passed; exit `2` means an input or output failed. The worklist preserves the stored policy separately from coverage: a skipped applicable engine can make coverage incomplete even when the policy passed and no scan error was recorded.

Start with a manifest and an installed package. Equivalent versioned package URLs share one work item, even if producers spell the package or ecosystem differently. Qualifiers, subpaths and installed versions can distinguish packages. Within each scope CRAB correlates advisory IDs and aliases, then groups identities with the same reported fix and review reasons. Each observation keeps its reported package, fingerprint, correlation group, input numbers, severity and suppression. License policy findings and findings without a package or manifest are outside this worklist. Container image package advisories appear only with `--images`, in their own section ([image packages](#image-packages)).

| Worklist result | What to do |
|---|---|
| Known fixed package version | The listed advisories agree on an exact package release. New OSV scans mark `tool.version` with `+osvfix.1` when using the range-aware adapter and duplicate-fix checks. The exporter requires this provenance and a newer SemVer. Older reports remain readable, but a larger version alone cannot establish that the fix applies to the installed release line. Re-import the original OSV evidence to reassess it. |
| Manual review | Inspect the findings and source inputs. A fix may be missing, producers or advisories may report different releases, or the stored value may not establish an upgrade. CRAB does not assume the highest version fixes every advisory or split conflicting aliases into separate recommendations. |
| Trivy release line unknown | CRAB selects the lowest newer comparable version, preferring the installed major and minor. Mixed or unsupported lists require manual inspection. Older reports can contain the first entry even when it is a downgrade ([#149](https://github.com/jarhu/crab-risk-scan/issues/149)). Check the original producer report; the worklist never promotes this value to an upgrade. |
| Parent upgrade not verified | A path shows how the **installed** dependency is reached. It says nothing about which future parent release, if any, resolves the advisory. Neither a fixed leaf version nor an installed parent edge verifies a parent upgrade. |

`--inventory MANIFEST BOM.json` is repeatable, once per exact manifest in the report. An unknown manifest is an error. Supply a local CycloneDX inventory for **that manifest and revision**; CRAB cannot authenticate the pairing. Component declarations may be nested below top-level components or the metadata component. Only explicit `dependencies[].dependsOn` edges establish a path from `metadata.component.bom-ref`; containment does not. An ambiguous join, missing root, unmatched component or disconnected graph yields no path. The direct/indirect flag in a saved scan is **not** a path.

A finding joins a graph component through the package URL recorded in the report, in any ecosystem. Importers record one for npm, yarn, pnpm, pip, PyPI, Poetry, Cargo and crates.io packages even when the producer omits it; any other finding without a recorded package URL is `unmatched_component`.

Cycles are skipped. The exporter keeps up to eight simple paths of at most 32 components per package. A graph may contain at most 8,192 components and 32,768 edges and occupy at most 16 MiB. Traversal stops after 65,536 edge visits or 8,192 emitted path nodes per inventory; `truncated` means more paths may exist. Duplicate component or graph-node references and oversized inputs fail the export rather than merging graphs. Preserve the supplied BOM alongside the source report for inspection.

### Image packages

`--images` adds `image_packages` to the JSON document and a "Container image packages" section to the Markdown worklist. It answers which images and platforms of the report contain an affected package release:

```sh
crab-risk-scan remediation report.json --images --format markdown --output work.md
```

- **Selection.** Vulnerability findings of a package inside an identified image (`category` `container`, with `package` and `image_digest`), such as Trivy findings of a local image archive. License policy findings of an image inventory are not included.
- **Grouping.** One entry per package release across all images of the report. Package URLs are compared as in the manifest worklist, except that the `arch` and `distro` qualifiers are ignored: the same deb, apk or rpm release in an amd64 and an arm64 image, or with Trivy's `distro=debian-12.4` and `debian-12.5`, is one entry. Other qualifiers, subpaths and versions still distinguish packages, and a finding without a valid package URL is grouped only with identical package records. Separate builds of one release for each architecture are therefore one entry. `distro` is ignored whole, not normalized, so the same package name and version in two different distribution releases (apk `distro=3.18.4` and `distro=3.19.1`) is also one entry, although the two are separate builds: each image row keeps its own package URL, and fixed versions that differ between them make the change `manual_review` (`conflicting_fixed_versions`). The entry's `package` is one representative package record of the group.
- **`images`.** One row per image and recorded package URL, sorted by image digest: `image_digest`, `platform` (from `image_inventories`, else `image_archives`, else `null`), `index_digest` when the image was selected from an index, the image's own `purl`, and `inventory`, how that image's findings join its [image inventory](#image-inventories): `matched`, `ambiguous_component`, `unmatched_component`, or `not_supplied` when the image has no complete inventory. The status is recomputed from the inventory's components with the image inventory join rules; the `inventory_components` links and `ambiguous_findings` stored in a saved report are not used, so an edited link cannot report a match. A single-image SBOM (`inventory` with `image_digest`) counts as that image's inventory and is judged the same way: it links a finding to every component with the same base package URL and version, but when those span several package identities that the `arch`, `type` and `classifier` qualifiers cannot separate, the finding is `ambiguous_component`, not `matched`, as a per-image inventory row would give for the same image.
- **`changes`.** The same change buckets as the manifest worklist, computed over the findings of every image of the entry; each finding row adds its `image_digest`. The report keeps at most one fixed release per Trivy finding, so Trivy image fixes are always `manual_review` with `trivy_release_line_unknown` ([#149](https://github.com/jarhu/crab-risk-scan/issues/149)).

Containment in an image is not a dependency path: image entries have no `dependency_paths` or `parent_upgrade`. Without `--images` the document has no `image_packages` key and does not change. `remediation_version` stays 1; older strict validators of the remediation schema reject `image_packages` and `image_digest` in finding rows.

### Dependency paths in scan reports

`scan` and `ci` can embed the same manifest-to-package paths in the report itself, so the JSON, the API and the WebUI finding detail show which declared dependency brings in a vulnerable package:

```sh
crab-risk-scan scan . --dependency-graph services/api/package-lock.json api.cdx.json --output report.json
```

`--dependency-graph MANIFEST BOM.json` is repeatable, once per manifest, for at most 32 manifests. `MANIFEST` is the canonical repository-relative path that dependency findings record (`manifest`); absolute, `..`, `./`, backslash and network paths, and paths longer than 4,096 characters, are refused. Supply a local CycloneDX dependency graph produced for **that manifest and revision**. CRAB cannot authenticate the pairing: a BOM for another manifest or revision yields plausible but wrong paths. The report records the SHA-256 of each BOM so you can check which file was used. The flag works alongside `--inventory` and `--sbom`, which link components but never derive paths: pass the same BOM with `--dependency-graph` to get paths from it. Graphs inside the scanned checkout are accepted; paths never influence fingerprints, groups, exceptions, comparison or the policy result.

Each manifest-scoped dependency advisory gets `dependency_paths` with a `status` and up to eight `paths`. Every path starts at the graph's `metadata.component` and ends at the package; each node has the component's `ref`, `name` and `version`. The statuses are those of the worklist: `available`, `truncated`, `no_root`, `unmatched_component`, `ambiguous_component`, `no_path`, and `not_supplied` for an advisory whose manifest has no graph. With `--derive-dependency-paths`, two more statuses can appear: `unsupported_manifest` and `unreadable_manifest` ([dependency paths from lockfiles](#dependency-paths-from-lockfiles)). License policy findings, container-image findings and findings without a manifest or package get no field. The top-level `dependency_graphs` list names every supplied graph with its `manifest`, `sha256` and the number of `findings` that received its evidence. A graph for a manifest that no finding records is listed with `findings: 0`; unlike `remediation --inventory`, this is not an error.

The worklist limits apply per graph: eight paths, 32 components per path, 65,536 edge visits and 8,192 emitted path nodes shared by all packages of one manifest. A BOM may occupy at most 16 MiB; symbolic links are refused. Evidence that carries paths counts against a budget of 8 MiB per report (the compact JSON of each finding's evidence). Once a package's paths do not fit, its findings get `truncated` with no paths; statuses without paths, such as `not_supplied` or `unmatched_component`, are never replaced or counted; packages are visited in a fixed order, so the result is deterministic. A BOM that cannot be read or is not a valid CycloneDX graph (malformed JSON, duplicate references, more than 8,192 components or 32,768 edges, or invalid names, references or versions, including lone surrogate escapes) stops `scan` and `ci` with exit `2` and a fixed message naming the manifest, before anything is scanned and without writing a report. Every supplied graph is validated, even one for a manifest that no finding records.

For the report as written, each finding's `dependency_paths` equals the `dependency_paths` of its package in `crab-risk-scan remediation report.json --inventory MANIFEST BOM.json`, unless the report budget replaced it. The direct/indirect flag of a linked inventory is still **not** a path. Paths describe installed components only: they are not call paths, do not show reachability and do not verify that upgrading a parent resolves the advisory.

### Dependency paths from lockfiles

`scan` and `ci` can also derive the graph themselves from the lockfile that each dependency advisory names, with no BOM to supply:

```sh
crab-risk-scan scan . --osv osv.json --derive-dependency-paths --output report.json
```

For every manifest that a dependency advisory records (`manifest`) and that has no `--dependency-graph`, CRAB reads the file at that path in the scanned checkout. It never fetches from a registry, installs dependencies or runs a package manager. The paths, limits, budgets and statuses are those of [dependency paths in scan reports](#dependency-paths-in-scan-reports); a supplied `--dependency-graph` takes precedence for its manifest.

| Evidence | Graph | Notes |
|---|---|---|
| npm `package-lock.json` and `npm-shrinkwrap.json`, `lockfileVersion` 2 or 3 | Yes | The root is the lockfile's `""` entry, named after its `name` or, without one, after the lockfile. Each edge follows Node's `node_modules` lookup from the requiring package's install location, so nested versions get their own paths; a folder outside the root (`../`) is searched up to the folder that it shares with the root, so `../ext/sub` finds packages in `../ext/node_modules`, but never in the root's `node_modules`. Runtime, optional and peer dependencies are followed, and `devDependencies` only for folders outside `node_modules` (the root, workspaces and linked local folders); a dependency that is not installed has no edge. When the root entry has `workspaces` (a list, or `packages` in an object), the root depends on each workspace. npm records workspaces only in those patterns and as links in the root's `node_modules` (`node_modules/<name>` with `link: true`), where it also links the local folder dependencies of workspaces. A folder that such a link leads to counts as a workspace when the patterns include it, or when no package other than the root declares a dependency on `<name>` with a local folder spec that leads to it: `file:` or `link:`, or a path that starts with `.`, `/`, `~/` or a drive letter, as in npm. CRAB does not know where the checkout is, so an absolute path leads to every folder that it ends with. Patterns are read as npm reads them: a leading `./` or `/` is ignored, `*` and `?` match within one folder name, `**` any number of folders, `{a,b}` either, wildcards skip hidden folders and nothing inside `node_modules` is a workspace, and a pattern with an odd number of leading `!` excludes. CRAB errs towards fewer pattern matches: a pattern longer than 256 characters or with `[...]`, an extglob, a backslash or a brace range includes nothing, an exclusion applies wherever it appears, and an exclusion like that, a `workspaces` value that is not a list of at most 1,024 strings, or matching that would compare more than 4,194,304 characters leaves only the rule about links. A link target that the root still cannot reach, such as a workspace that CRAB did not recognise and that depends on another through a `file:` spec, becomes a child of the root in turn, in path order. Other links lead to their folders. One `name@version` installed in several folders is one package with a path through each copy. Each `ref` is the install location (`.` for the root), or `sha256:` and the SHA-256 of a location longer than 256 characters. |
| `Cargo.lock` | Yes | Cargo names no root, so the root is a node named after the lockfile with `ref` `.`. Its children are the packages without a `source` (workspace members and path dependencies) that no other package in the lockfile depends on, then, in name and version order, each such package that those children cannot reach, for example members that depend on each other through a dev-dependency. A version 1 `[root]` table is a package like the others. `ref` is `name@version`, plus the source in brackets, or `(path)` for a package without one, when two sources supply the same version; such a package is `ambiguous_component`. Each edge comes from one entry of `dependencies`, matched as Cargo compares sources: by kind and URL, ignoring a trailing `/` or `.git` and, on github.com, case; for git also by branch, tag or revision, ignoring the commit after the last `#` of a package's source. In version 1 and 2 lockfiles, which leave `branch=master` out of dependency strings, a git source without a branch, tag or revision equals `branch=master`; from version 3 they differ, as in Cargo. An entry without a source names the only package without one before any other; an entry that matches no package, or several, is left out. |
| npm `lockfileVersion` 1, `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `Pipfile.lock`, `uv.lock`, `requirements*.txt`, `go.mod`, `Gemfile.lock`, `composer.lock`, Maven and Gradle files, and every other manifest | No | `unsupported_manifest`. Some of these name no root or no edges (`requirements.txt`, `go.sum`), others need a parser that the standard library lacks (YAML). |
| Syft SBOMs from `--sbom`, an `--inventory` BOM | No | One BOM covers the whole repository. Its root is the scanned folder, not a manifest, so it cannot show which manifest declares a dependency. Pass a per-manifest BOM with `--dependency-graph` instead. |
| Trivy and OSV-Scanner results | No | The advisory rows that CRAB reads carry no dependency edges. CRAB runs Trivy without `--list-all-pkgs`. |

| Status | Meaning with `--derive-dependency-paths` |
|---|---|
| `available`, `truncated`, `no_path`, `unmatched_component`, `ambiguous_component` | As for a supplied graph. `unmatched_component` usually means that the advisory describes a different revision of the lockfile than the checkout, for example an imported report from another commit. |
| `unsupported_manifest` | CRAB derives no graph from this kind of manifest or lockfile version. |
| `unreadable_manifest` | The lockfile is a supported kind but could not be used: it is missing from the checkout, or it or a parent folder is a symbolic link, junction, hard link or special file, or it is larger than 16 MiB, or it is not valid UTF-8 JSON or TOML, or it has more than 8,192 packages or 32,768 dependency entries, or its npm module lookups would search more than 524,288 folders in all (deep install locations), or it has invalid names, versions or duplicate packages. The scan continues and its exit status is unchanged; the report records no error and no file content. |
| `truncated` without paths | Also used when a report already has 32 graphs: derived graphs fill the slots left by `--dependency-graph` in manifest order, and later lockfiles are not read. |
| `not_supplied` | Not used with this flag. |

`dependency_graphs` lists each derived graph with `source: "lockfile"` and the SHA-256 of the lockfile bytes; rows without `source` are supplied BOMs. Manifests without a graph have no row. Lockfiles come from the scanned checkout and are untrusted: a lockfile that does not match `node_modules`, or a `Cargo.lock` edited by hand, yields plausible but wrong paths. As with supplied graphs, the paths describe installed components only and never influence fingerprints, groups, exceptions, comparison or the policy result. Server jobs cannot request the flag.

## Dependency reachability (Python)

**`not_observed` means that no direct call to an affected symbol was observed in first-party Python code in the analyzed scope.** Calls made by other dependencies are not analyzed, and the result is not proof that the vulnerable code cannot be reached. `unknown` means the analysis could not decide. Use the evidence to order work, not to close advisories.

`scan` and `ci` can record, for each Python dependency advisory, whether application code statically calls a symbol that the advisory affects:

```sh
crab-risk-scan scan . --osv osv.json --advisory-symbols /srv/crab/advisory-symbols.json --output report.json
```

`--advisory-symbols FILE` is opt-in. Without it, reports are byte-identical to earlier releases. The file must be a trusted local file **outside the checkout**: a path inside the scanned directory or a network (UNC) path is refused, and `ci` also refuses a path inside the CI workspace, even outside the scanned subdirectory. A file that is missing, not a regular file (symbolic links are refused), larger than 4 MiB or invalid stops `scan` and `ci` with exit `2` and the fixed message `invalid advisory symbol metadata (use a trusted file outside the checkout)` before anything is scanned; no file content is echoed.

### Symbol metadata

The format is published as [`advisory-symbols-v1.schema.json`](../crab_risk_scan/schemas/advisory-symbols-v1.schema.json). This synthetic example names one advisory:

```json
{
  "version": 1,
  "source": "internal-triage",
  "as_of": "2099-01-01",
  "advisories": [
    {"id": "PYSEC-2099-1", "aliases": ["CVE-2099-0001"], "ecosystem": "PyPI", "package": "widgetlib",
     "symbols": ["widgetlib.parse", "widgetlib.compat.parse", "widgetlib.Parser.feed"]}
  ]
}
```

- `source` names where the mapping came from (up to 128 characters of letters, digits and `_ . : / -`); `as_of` is the date it was prepared. Both are copied into the report.
- `ecosystem` is `PyPI` (any letter case). `package` is the distribution name; names compare after PEP 503 normalization (`Widget_Lib` equals `widget-lib`).
- `id` and `aliases` (up to 32, possibly empty) are advisory identifiers. An entry matches a finding for the same package when its `id` or an alias equals the finding's advisory (`rule`) or one of the finding's `aliases`. Several records may share an alias, for example a GHSA and a PYSEC record of one CVE: the symbols of every matching entry are combined. Two entries for one package with the same `id` are refused as ambiguous.
- `symbols` lists 1 to 64 dotted names (2 to 16 ASCII identifier segments, at most 256 characters each), written as application code references them after import. The first segment is the import root, which can differ from the distribution name. List public re-export paths too: if `widgetlib.parse` is also importable as `widgetlib.compat.parse`, name both.
- At most 10,000 entries. Unknown keys, duplicates, non-standard JSON constants and invalid dates are refused.

CRAB reads symbols only from this file. It ignores any symbol data in imported producer reports, and `db update` does not provide symbol metadata. Whether the advisory applies to the installed version is the producer's decision; CRAB does not re-check version ranges.

### What is analyzed

A finding is assessed when it is a dependency vulnerability (`category` `sca`, `kind` and `risk_type` `vulnerability`, no image digest) for a Python package: its package URL has the `pypi` type, or its ecosystem is PyPI, pip, Pipenv, Poetry, uv or python-pkg. Malicious-package (`MAL-`) and license findings, container image findings and other ecosystems get no field.

The scope of a finding is the directory of its `manifest` and everything below it. Paths are relative to the scanned directory, and `.` is the scanned directory itself. Every `.py` file in scope counts as application code, tests included. Projects nested below the manifest are included too, so a root manifest's scope can over-report calls made by a nested project with its own manifest. CRAB walks the scanned directory once, skipping `.git`, `.venv`, `__pycache__`, `node_modules`, `site-packages`, `dist-packages`, directories that contain `pyvenv.cfg`, symbolic links and anything that is not a regular file. At most 20,000 files of at most 1 MiB each are analyzed; files are decoded as UTF-8 and parsed with `ast.parse`. They are never imported, compiled to code objects or executed, and no warning text is printed. A file that cannot be read, decoded or parsed is also an existing built-in scan error, so it already fails the scan with exit `2`; the reachability pass adds no report errors. A file whose name is not valid UTF-8 is not analyzed and is counted as `walk_error`, because its path cannot be written to the report; it makes the analysis incomplete only for the scopes that contain it.

The supported subset is static and flow-insensitive per file:

- Absolute imports: `import widgetlib`, `import widgetlib.sub`, `import widgetlib.sub as ws` and `from widgetlib.sub import Thing as T`.
- A call is observed when a name or attribute chain that resolves through those imports to an affected symbol is called (`widgetlib.parse(x)`, `ws.Thing()`, `T()`) or used as a decorator. Calling an affected class counts as a call of the class.
- Type annotations are not references. A call written inside a parameter, return or variable annotation is analyzed like any other call, because Python evaluates it.

Not supported, and reported as `unknown` with a reason rather than as `not_observed`: relative imports and imports through local modules (re-exports), star imports, dynamic imports (`importlib`, `__import__`, `runpy`, `pkgutil.resolve_name`, `pydoc.locate`, `sys.modules` other than a membership test, and lookups by name on `builtins` or `__builtins__`), `exec`, `eval` and `compile`, attribute lookups by name (`getattr`, `vars`, `__dict__`, `__getattribute__`, `globals()`, `locals()`, `operator.attrgetter` and `methodcaller`), affected symbols passed or assigned instead of called, calls through instances or subclasses, and names that are both imported and bound some other way in the same file (including PEP 695 type parameters). Bindings are not resolved by scope: a builtin such as `__import__`, `exec` or `getattr` counts as the built-in unless the file binds that name at module level or declares it `global`; a parameter, local, class attribute or comprehension variable of the same name does not hide it. Calls inside dependencies, C extensions, entry points, configuration-driven loading and frameworks that call application code are never analyzed.

### Statuses and reasons

| Status | Meaning |
|---|---|
| `observed` | At least one direct call of an affected symbol in scope. `calls` lists where. |
| `not_observed` | Symbol metadata matched, the scope was analyzed completely, and no call or limitation was found. `reasons` is empty. |
| `unknown` | At least one reason below applies and no call was observed. |

An `observed` finding also lists the reasons that apply, as other analysis limits in its scope.

| Reason | Meaning |
|---|---|
| `no_symbol_metadata` | No metadata entry matches the advisory and package; `metadata` is null and `symbols` is empty. |
| `no_manifest` | The finding records no manifest; `scope` is null and nothing is analyzed. |
| `manifest_not_found` | The manifest's directory is not in the walked tree (missing or excluded). |
| `no_source_files` | The scope holds no `.py` file. |
| `analysis_incomplete` | A `.py` file in scope could not be read, decoded or parsed or has a name that is not valid UTF-8, or the walk failed or reached its file limit. |
| `dynamic_import` | A dynamic import with a non-literal module name, or a literal naming the affected package (`pkg:attr` is read as `pkg.attr`). A literal naming a helper module such as `importlib`, any use of `sys.modules` other than a membership test or `keys()`, and a lookup by name on `builtins`, `importlib`, `runpy`, `pkgutil` or `pydoc` count as non-literal. |
| `dynamic_code` | `exec`, `eval` or `compile` is used. |
| `dynamic_attribute` | `getattr`, `vars`, `__dict__` or `__getattribute__` on the affected package or symbol (anywhere in an attribute chain, as in `widgetlib.__dict__.get('parse')`), or `operator.attrgetter`, `methodcaller`, `globals()`, `locals()` or `vars()` without an argument in a file that imports the package. |
| `star_import` | `from <package> import *`. |
| `indirect_reference` | An affected symbol or one of its modules is assigned, passed or returned instead of called. |
| `member_access` | A member of an affected symbol is used (`widgetlib.Parser.from_string()` when `widgetlib.Parser` is affected), an affected method's class is called or subclassed, or an affected class is subclassed. |
| `ambiguous_binding` | A name imported from the package is also assigned, defined, used as a parameter or imported from elsewhere in the same file. |
| `reexport` | A name imported from the package may be re-exported through a local module: a file in scope imports from a local or relative module, or star-imports one, and a file anywhere in the scanned directory imports an affected name, directly or through a chain of renamed imports from local modules (`from compat import parse as load`). A local module is a `.py` file or any directory above one, so PEP 420 namespace packages count. |
| `shadowed_module` | A local module, or a directory above a `.py` file, has the same name as the affected import root. |

The finding field `reachability` holds `status`, `analysis` (`first_party_direct_calls`), `scope`, `files` (analyzed `.py` files in scope), `metadata` (`source`, `as_of` and up to 32 matching advisory `advisories`, or null), `symbols` (sorted, up to 256) with `symbol_count`, `calls` (up to 20, sorted by path, line, column and symbol; each has `symbol`, `path`, `line` and a 1-based character `column`) with `call_count`, and sorted `reasons`. The top-level `reachability` object records `version` 1, `ecosystem` `pypi`, the metadata `source`, `as_of`, `sha256` of the file and number of `advisories`, the walk `coverage` (`status` complete, partial or skipped; `files` analyzed, `excluded` directories and entries, `failed` files; `reasons` such as `syntax_error`, `size_limit`, `decode_error`, `recursion_limit`, `walk_error`, `file_limit` and `expected_directory`, or `no_python_findings` when nothing was assessed and the walk was skipped), and `counts` per status. Output is sorted throughout, so the same inputs give byte-identical JSON.

The evidence is reporting metadata only. It never changes fingerprints, severity, suppression, groups, comparison, prioritization, the policy gate or the exit status. `not_observed` never produces a VEX `not_affected` statement or an exception: record an exception yourself when a review concludes the advisory does not apply. HTML, Markdown, CSV, SARIF, DOCX, Code Quality and VEX outputs do not show the evidence yet; the JSON report, the API and the WebUI finding detail do. `gate` and `report` keep the fields of a saved report unchanged.

## Ownership

`scan` and `ci` can name the service and the owners of every finding. Ownership is opt-in: without `--service-map` or `--codeowners`, reports are unchanged. It is reporting metadata only. It never changes fingerprints, exceptions, policy gates or server authorization: a user named in CODEOWNERS gains no access to a project.

| Flag | Effect |
|---|---|
| `--service-map FILE` | A service map v1 JSON file ([schema](../crab_risk_scan/schemas/service-map-v1.schema.json)). An invalid file adds the error `invalid_service_map` and the scan exits 2. |
| `--codeowners FILE\|auto` | A CODEOWNERS file. `auto` uses the first of `.github/CODEOWNERS`, `CODEOWNERS`, `docs/CODEOWNERS` and `.gitlab/CODEOWNERS` under the ownership root; none found is recorded as `not_found` and is not an error. An unreadable or oversized file, or with `auto` a candidate reached through a link or junction, adds `invalid_codeowners` and the scan exits 2. |
| `--ownership-root DIR` | The checkout root that map and CODEOWNERS paths are relative to. It must contain the scanned directory. Default: the scanned directory for `scan`; for `ci`, the CI workspace when it contains the scanned directory. |

A finding's path is matched as the scanned directory's path below the ownership root (`root_prefix`) plus the finding `path`. In a monorepo job that scans `services/payments`, the finding `src/app.py` is matched as `services/payments/src/app.py`. The stored `path` stays relative to the scanned directory.

### Service map

```json
{"version": 1, "services": [
  {"name": "payments", "paths": ["services/payments/"], "owners": ["@example/payments"]},
  {"name": "payments-api", "paths": ["services/payments/api/", "openapi/payments.yaml"], "owners": ["api@example.com"]}
]}
```

| Field | Rule |
|---|---|
| `name` | Lowercase letters, digits, `.`, `_` and `-`, at most 64 characters, starting with a letter or digit. Unique. |
| `paths` | 1 to 200 paths relative to the ownership root, POSIX style. A path ending in `/` covers that directory tree; any other path names one file. No leading `/`, `.` or `..` segments, `\`, `:`, glob characters or control characters. |
| `owners` | Optional, at most 50: `@user`, `@org/team` or an email address |
| Limits | 1 MiB file, 1,000 services |

The longest matching path wins, so nested services work: above, `services/payments/api/handler.py` belongs to `payments-api` only. Several services with the same longest path make the finding `shared` with all their names. No match is `unmatched`.

### CODEOWNERS

CRAB reads GitHub CODEOWNERS syntax. Each line is a pattern followed by owners. `#` at the start of a token begins a comment, and `\#` is a literal `#`. Patterns are gitignore style:

| Pattern | Matches |
|---|---|
| `*.js` | A pattern without `/` (other than a trailing one) matches at any depth |
| `/docs/` | A leading `/` anchors the pattern at the ownership root; a pattern with an inner `/` is anchored too |
| `apps/` | A trailing `/` matches everything below a directory of that name |
| `/apps/github` | A matching directory covers its whole tree |
| `docs/*` | Files directly in `docs`, not in its subdirectories |
| `**/logs`, `logs/**`, `a/**/b` | `**` matches any number of directories |
| `?` | One character other than `/` |

The last matching line wins. A line without owners marks its files as unowned. Lines with `!` or `[` (negation, character classes and GitLab section headers), an owner that is not `@user`, `@org/team` or an email address, or a pattern over 1,024 characters are ignored and counted in `ignored_lines`. A file over 3 MiB or with more than 10,000 rules is rejected. With `auto`, the file and every directory on the way to it must be inside the ownership root without symbolic links, junctions or other reparse points. Matching works segment by segment without backtracking regular expressions.

### Precedence

| Situation | `owners` | `owner_source` |
|---|---|---|
| A CODEOWNERS rule matches | The rule's owners, possibly none | `codeowners` |
| No rule matches, the finding is in one or more services | The union of the services' owners | `service_map` |
| Neither | none | `null` |

A finding without a path, or with an `image_digest` (image findings describe the image, not a checkout file), is `no_path` with no services and no owners.

### Report fields

Each finding gets `ownership`: `service` (`matched`, `shared`, `unmatched` or `no_path`), `services`, `owners` and `owner_source`. The report gets an `ownership` block:

| Field | Content |
|---|---|
| `root_prefix` | The scanned directory below the ownership root, `""` or ending in `/` |
| `service_map` | `version`, `sha256` of the file and the number of `services`, or `null` |
| `codeowners` | `status` (`complete` or `not_found`), `path` below the root for `auto` (`null` for an explicit file), `sha256`, `rules` and `ignored_lines`, or `null` |
| `services` | Every service with its `owners` and open `findings`, busiest first |
| `owners` | Every owner with open `findings`, busiest first |
| `counts` | Open findings that are `matched`, `shared`, `unmatched`, `no_path` and `unowned` (no owners) |

Counts cover unsuppressed findings only. `gate` can recompute counts after exceptions change; `report` renders the saved values. The Markdown report and the GitHub job summary add an Ownership section; the CI console summary adds `Ownership:` and `Owners:` lines with the ten busiest services and owners.

## Security notes

| Format | Protection |
|---|---|
| All | Reports contain CRAB-curated messages and structured fields only. Producer descriptions, source fragments and secret values are never copied. The only exception is opt-in: `--keep-raw DIR` copies raw engine reports into a private folder that no report links to. |
| Markdown | Untrusted values are on one line, Markdown punctuation is backslash-escaped (pipes, backticks, brackets, `@`), and `&`, `<`, `>` and `"` become entities. A crafted path cannot break a table, open a code span, inject HTML or mention a user. Link targets, including SARIF `help.markdown`, are percent-encoded except for URL delimiters, so a crafted `help_uri` cannot close the link, add an image or split a table cell. |
| HTML | Data is JSON in a non-executable `<script type="application/json">` block with `<`, `>` and `&` written as `\u003c`, `\u003e` and `\u0026`. The page is built with DOM APIs and `textContent`; it never assigns data to `innerHTML`. Links are created only for `http` and `https` URLs. |
| HTML | A Content-Security-Policy meta tag sets `default-src 'none'` and allows the inline script and stylesheet only by SHA-256 hash. Images, forms, frames and network requests are blocked. |
| CSV | Text cells that start with `=`, `+`, `-`, `@`, tab or carriage return get a leading apostrophe, so spreadsheets do not evaluate them as formulas. Numbers are written as numbers. |
| DOCX | XML-illegal control characters are replaced. python-docx is imported only when a DOCX is rendered. |

## Output files and directories

`scan`, `report`, `remediation`, `ci`, `sbom --output`, `analysis show --output` and `engines install --manifest` write each file atomically: to a temporary file in the same directory, then by rename. The temporary file has mode 0600 on POSIX (the engine manifest 0644, so that every scanning account can read it) and the directory's ACL on Windows. A failure before the rename leaves the previous file intact and removes the temporary file. A hard process kill can leave a `.crab-*.tmp` file; delete it. `remediation` and `analysis show` refuse an `--output` that is one of their input files, also when the input is named through a link. `analysis preview` and `analysis run` create a new file instead, as `admin create-token` does (below). `--keep-raw DIR` creates a new private folder and its files under the same checks ([keeping raw engine reports](integrations.md#keeping-raw-engine-reports)).

A checkout can ship a link such as `crab-results -> ~/.ssh`. CRAB therefore treats these directories as untrusted: the scanned directory, the CI workspace (`ci`), and the working directory, unless it is the filesystem root or your home directory. Below an untrusted directory, no component of an output path may be a symbolic link, junction or other reparse point, and every component must be a directory. Above them, links belong to your environment and are followed. On macOS, for example, `/var` is a link to `/private/var`. A followed link that leads into an untrusted directory or any directory below it, such as `/tmp/results -> checkout/build`, counts as inside that directory, so a link after it is refused. CRAB determines where the link really leads from the directory it reaches, not from its spelling, and refuses a link whose real location it cannot check. On POSIX, a link owned by a user other than you or root is refused there too. CRAB normalizes `..` before checking, so `a/link/../report.json` writes `a/report.json`. An existing destination must be a regular file. A link, directory, FIFO or device is refused. A refusal fails the command with exit 2 and a message that names the path. Choose a trusted destination outside the checkout, such as a temporary directory of the CI job, rather than the target of a link that the checkout provides. Outside `ci`, only the scanned directory and the working directory are untrusted: when you scan a subdirectory of a checkout from outside that checkout, links elsewhere in the checkout are followed. Run CRAB from the checkout root, or keep outputs and `--keep-raw` outside the checkout.

| | POSIX | Windows |
|---|---|---|
| New directories | Mode 0700; existing directories keep their mode | Created with mode 0700. Python 3.13 (also 3.12.4 and 3.11.10) restricts access to the owner. Older versions and existing directories inherit the parent's ACL. |
| New and replaced files | Mode 0600 | Inherit the directory's ACL |
| Refused links | Symbolic links | Symbolic links, junctions and other reparse points |
| Paths refused without file system access | `//host/share` | UNC and device paths (`\\host\share`, `\\?\`, `\\.\`), alternate data streams and device names such as `NUL` or `COM1` |
| Concurrent changes | Every step after the check is relative to an open directory descriptor, so renaming a checked directory cannot redirect the write. | No directory descriptors: CRAB checks the directory's identity again before the rename. Write to a directory that only your account can change. |

`admin create-token --output-file`, `analysis preview --output` and `analysis run --output` apply the same checks to the file's directory (`analysis` also treats `--source` as untrusted), refuse any existing entry at the file name, including a link, create the file exclusively and remove it if writing fails or, for a token, if saving it fails. `engines install --manifest` checks its path before anything is downloaded; its folder must already exist. On POSIX the token file has mode 0600. On Windows it inherits the directory's ACL and is not owner-only: in an existing shared directory, every account the ACL admits can read the token. Use a directory whose ACL grants access only to your account.

## Code Quality and VEX

Code Quality contains open findings with a checkout path. Severity: critical `blocker`, high `critical`, medium and unknown `major`, low `minor`, info `info`. The fingerprint is the CRAB fingerprint, and the line is 1 when unknown.

VEX contains sca and container findings with a package. License findings are policy results and are excluded. Each vulnerability affects its component by purl, and its `bom-ref` is `crab-<fingerprint>`. The serial number is a UUIDv5 over the target, revision and the finding states.

| Exception | `analysis` |
|---|---|
| None, or an expired exception | `state: in_triage` |
| accepted | `state: exploitable`, `response: [will_not_fix]` |
| false_positive | `state: false_positive` |
| not_affected | `state: not_affected` with the exception's justification |

Ratings come from the CVSS score and vector (`CVSSv4`, `CVSSv31`, `CVSSv3`, `CVSSv2` or `other`). Without CVSS, one rating carries the CRAB severity. CWE identifiers become numbers.

## Policy profiles

With `--profile ID` on `scan`, `ci` or `gate`, or a profile threshold in the policy, the report gains an optional top-level `profiles` array: each selected [policy profile](profiles.md) with its mapping revision, data SHA-256, source link, notice, status counts and one result per control (`findings`, `no_findings_in_scope`, `insufficient_evidence`, `manual_review` or `unsupported`, with finding fingerprints, the suppressed count, the evidence it rests on and evidence gaps). The technical Markdown and HTML reports add a "Policy profiles" section with one table per status, the remediation, the gaps, the source link and the notice; the executive template, SARIF, CSV, DOCX, Code Quality and VEX are unchanged. Every result repeats "Profile results are not a compliance determination." Without profiles the report and its renderings are unchanged.

## Credential identity

Credential findings (category `secrets`, Bandit B105, B106 and B107, and `crab/CRAB-BUILD-002`) get a `credential_identity` only when the scan has a valid `CRAB_CREDENTIAL_KEY` and can read the flagged source lines. Without one, no exception suppresses the finding and baselines never match it. When a scan produces credential findings without an identity, or `CRAB_CREDENTIAL_KEY` is set but is not exactly 64 hexadecimal characters, the report gains an optional top-level `credential_identity` object:

| Field | Value |
|---|---|
| `key` | `missing` (not set), `invalid` (set but malformed, so ignored) or `present` (valid; the source lines could not be read or the finding has no line range) |
| `unidentified` | Number of credential findings without an identity |

The field holds no key material or source text. `scan` prints the same statement as a warning on stderr, and the `ci` console summary adds a `Credential identity:` line. Reports without the field had either no credential findings without an identity or were produced by an older CRAB.

## Consumer notes

| Platform | Use |
|---|---|
| GitHub | Upload `report.sarif` with `github/codeql-action/upload-sarif`. The upload needs `security-events: write`. GitHub's SARIF reference does not list `suppressions`, so dismiss alerts in GitHub as well (not tested). Append `report.md` to `GITHUB_STEP_SUMMARY`; the step summary limit is 1 MiB. |
| GitLab | Publish `gl-code-quality-report.json` as `artifacts:reports:codequality` (all tiers). On Ultimate, publish `report.sarif` as `artifacts:reports:sarif`. GitLab ingests SARIF only from a job that succeeds, so run the gate in a separate job with `crab-risk-scan gate`. GitLab skips suppressed results and classifies results with a CVE tag as dependency scanning, CWE-798 and other secret CWEs as secret detection, and the rest as SAST. |
| Azure DevOps | Publish `report.sarif` in a build artifact named `CodeAnalysisLogs` for the SARIF SAST Scans Tab extension. With GitHub Advanced Security for Azure DevOps, publish it with the `AdvancedSecurity-Publish@1` task (not tested). Upload `report.md` with `##vso[task.uploadsummary]`, and publish `report.html` as an artifact. |
| Dependency-Track and VEX consumers | Import `report.vex.json` next to the CycloneDX SBOM from the same scan. |

[Architecture](architecture.md) · [Scanner integrations](integrations.md) · [SARIF specification](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html) · [GitHub SARIF support](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support) · [GitLab SARIF reports](https://docs.gitlab.com/user/application_security/detect/sarif/) · [CycloneDX VEX](https://cyclonedx.org/capabilities/vex/)
