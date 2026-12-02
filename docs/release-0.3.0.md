# 0.3.0 release decision

**HOLD — do not tag or publish.** As of 1 December 2026, the assessed upstream `main` commit is [`db327d5`](https://github.com/jarhu/crab-risk-scan/commit/db327d518e807a4644670766a4ac5c6911933283). All 17 follow-up fixes are merged, including all five P1s. The Checkov dependency conflict, missing exact-commit release rehearsals and release settings below prevent approval. **Accepted residual findings: none recorded.** [Issue #10](https://github.com/jarhu/crab-risk-scan/issues/10) remains open; 0.3.0 is a candidate, not a published release.

## Evidence

| Scope | Result | What it does not prove |
|---|---|---|
| Upstream `main` | [Test run 45278388168](https://github.com/jarhu/crab-risk-scan/actions/runs/45278388168) passed on `db327d5`: Linux/Python 3.11, Windows and macOS/Python 3.13 unit jobs, live Ubuntu engines, PostgreSQL concurrent completion, WebUI and installation of a locally built wheel. | No sdist install, multi-architecture image rehearsal, offline Compose run on this SHA or registry installation. |
| PR #24 deployment | [Run 45271238537, attempt 1](https://github.com/jarhu/crab-risk-scan/actions/runs/45271238537/attempts/1) passed. The [archived evidence](https://github.com/jarhu/crab-risk-scan/actions/runs/45271238537/artifacts/14866116634) identifies **PR test merge `b9708c2`** (head `b1fc83b`), x86_64. With `PREFETCH_DB=true` and `--network none`, Trivy 0.76.2 and OSV-Scanner 2.7.1 both completed: 15 findings, no errors, policy exit 1. SQLite and PostgreSQL workers produced an SBOM component and Markdown/DOCX exports. PostgreSQL retries stored one scan. | Its build digests and database hashes identify **those local PR builds**, not release images, a release snapshot or arm64 results. |
| Dependency PR | [#4](https://github.com/jarhu/crab-risk-scan/pull/4) merged as `f3c0be8`: SQLFluff 3.4.2 → **4.2.0**, Checkov's locked asteval 1.0.6 → **1.0.9**. The [live engine job](https://github.com/jarhu/crab-risk-scan/actions/runs/45278388168/job/138056054897) installed the pinned engines and passed `test_parser_gates` (clean, matching and malformed SQL/Mojo) and `test_terraform_powershell_and_redacted_secret` (real Checkov). | Installation with `--require-hashes --no-deps` verifies selected wheel bytes, **not compatibility** with their declared dependencies. |

## Disposition of the 17 follow-up findings

Numbering follows the [PR #3 **follow-up** on `0e9b11f`](https://github.com/jarhu/crab-risk-scan/pull/3#issuecomment-7067294710), not earlier review IDs in test comments. Each row is **fixed on `main`**. Regression names below are in [the tested tree](https://github.com/jarhu/crab-risk-scan/tree/db327d518e807a4644670766a4ac5c6911933283/tests); deployment evidence for finding 13 is scoped separately above.

| ID | Merged PR / closed issue | Fix and regression evidence |
|---|---|---|
| 1 · P1 | [#18][p18] / [#5][i5] | WebUI rejects unsafe Windows, absolute and device paths *before* filesystem access; `test_rejects_unsafe_route_paths_before_filesystem_access`. |
| 2 · P1 | [#18][p18] / [#5][i5] | Confined path leases intersect the original and current project grants. `test_claim_binds_maintainer_jobs_to_current_and_original_project_grants` checks the lease; `test_execute_rechecks_the_project_root_before_scanning` checks the worker's resolved target. |
| 3 · P1 | [#18][p18] / [#5][i5] | Authenticated worker requests stop at redirects. `test_authenticated_worker_request_stops_at_redirect` checks the transport, not just the URL parser. |
| 4 · P1 | [#19][p19] / [#6][i6] | PowerShell probe and scan use the same trusted, pinned absolute manifest, not inherited module paths. `test_pssa_probe_and_scan_use_only_the_installed_manifest` covers target shadowing; `test_pinned_powershell_module_scans_a_clean_script` runs the module. |
| 5 · P1 | [#19][p19] / [#6][i6] | GitLab gates only the new private scan output. `test_failed_scan_never_publishes_old_or_partial_report` and `test_gate_uses_current_scan_for_clean_and_policy_results` exercise the shipped shell template. |
| 6 · P2 | [#20][p20] / [#8][i8] | DOCX relationship parts are parsed as XML; `test_template_safety_checks` rejects malformed XML and external template links even in UTF-16 while allowing an ordinary hyperlink. |
| 7 · P2 | [#20][p20] / [#8][i8] | Uploads and worker completions hold a concurrency slot through storage; validation stops at the first error. `test_slot_is_held_during_storage`, `test_schema_validation_stops_at_the_first_error`. |
| 8 · P2 | [#20][p20] / [#7][i7] | An unexpired, current claim is required to commit. Repeats return the same scan ID, with one scan per job. `test_expiry_and_reassignment_to_same_worker_reject_old_claim`, PostgreSQL `test_simultaneous_retries_store_one_scan`. |
| 9 · P2 | [#20][p20] / [#7][i7] | A disappearance without comparable target and producer coverage is `unverified`, not remediation. `test_comparison_and_new_only` checks a target change; server `FindingTests.test_compare` checks producer failure. |
| 10 · P2 | [#20][p20] / [#7][i7] | Credential exceptions require a project-scoped key and exact unchanged source. `test_credential_fingerprints_require_a_project_key_and_exact_source`, `test_new_only_gate_keeps_unverified_credentials_actionable` and `test_old_report_credentials_ignore_cross_scan_exceptions`. |
| 11 · P2 | [#20][p20] / [#7][i7] | Truncated file discovery marks affected engine coverage partial or failed; the scan and saved-report gate return 2. `test_truncated_inventory_fails_the_scan_and_gate`. |
| 12 · P2 | [#20][p20] / [#7][i7] | OSV emits a fixed release only for a matching supported SemVer interval. `test_osv_fixed_matches_the_installed_release_line` covers disjoint lines, prereleases, unknown versions and Git ranges. Without `fixed_version`, the [VEX renderer](../crab_risk_scan/reports/vex.py) emits no versioned upgrade advice. |
| 13 · P2 | [#24][p24] / [#9][i9] | Build-stage `CRAB_ENGINE_DIR` exposes Trivy before database prefetch. The PR smoke above built the production scanner Dockerfile, then ran both database-backed engines without a network or mounted database. |
| 14 · P2 | [#20][p20] / [#7][i7] | On a miss, GitLab seeds the writable cache from the trusted image's prepared data. `test_cache_miss_seeds_from_the_image` and `test_cache_is_pull_only_outside_protected_branches`; an image without prepared data is not a cache source. |
| 15 · P2 | [#20][p20] / [#7][i7] | Azure propagates a required-upload failure after setting diagnostic outputs; an existing report does not turn exit 2 into success. `test_required_upload_error_fails_with_diagnostics`. |
| 16 · P2 | [#20][p20] / [#8][i8] | Summary queries do not fetch compressed reports/SBOMs. `test_history_and_dashboard_load_only_summary_columns` inspects SQL for history and dashboard requests. |
| 17 · P3 | [#20][p20] / [#8][i8] | The findings endpoint uses the shared page limit. `test_history_and_dashboard_load_only_summary_columns` requests findings pages 100000 (valid, empty) and 100001 (HTTP 422). |

## Conditions for release

1. **Resolve the dependency conflict.** A fresh CPython 3.13 environment installed the [Checkov lock](../crab_risk_scan/engines/checkov-requirements.txt) with `--require-hashes --no-deps --only-binary=:all:`. `python -m pip check` then exited **1**: `checkov 3.2.495 has requirement asteval==1.0.6, but you have asteval 1.0.9.` The [selected Checkov](https://pypi.org/pypi/checkov/3.2.495/json) and [3.4.14](https://pypi.org/pypi/checkov/3.4.14/json) both declare that older pin. Select a reviewed, compatible set that retains the security fix. Require the hash install, `pip check` and live parser/Checkov fixtures on the resulting commit. The prior successful fixture is not a waiver.
2. **Rehearse the exact intended tag commit before tagging.** Retain green upstream suite and deployment runs for that SHA, a wheel built from the sdist and installed outside the checkout, and scanner **and** server image builds for `linux/amd64` and `linux/arm64`. Record build inputs, engine versions, database snapshot hashes, and an isolated offline scan plus SQLite/PostgreSQL worker results. Requalify if the commit or inputs change.
3. **Establish authority and protections.** Upstream reported zero environments, zero rulesets and no tags. The checking account had no push, maintain or admin permission. The [public PyPI project endpoint](https://pypi.org/pypi/crab-risk-scan/json) returned 404; this cannot establish whether a pending trusted publisher exists. An authorized maintainer must verify the protected environments, reviewers, tag rules and matching PyPI publisher per [release settings](ci.md#release-settings), then record the decision and approvals before creating the tag.
4. **Verify what users receive.** After approved publication, record the tag, commit, release run and approvals, published wheel version and SHA-256, and the registry index/platform digests for both images. Install the published wheel and pull both images by digest; repeat the offline and Compose checks against those artifacts. Attach the reports, versions, snapshot hashes and run links to issue #10. No published wheel hash, registry digest, post-publication run or maintainer sign-off is available for this decision.

[p18]: https://github.com/jarhu/crab-risk-scan/pull/18
[p19]: https://github.com/jarhu/crab-risk-scan/pull/19
[p20]: https://github.com/jarhu/crab-risk-scan/pull/20
[p24]: https://github.com/jarhu/crab-risk-scan/pull/24
[i5]: https://github.com/jarhu/crab-risk-scan/issues/5
[i6]: https://github.com/jarhu/crab-risk-scan/issues/6
[i7]: https://github.com/jarhu/crab-risk-scan/issues/7
[i8]: https://github.com/jarhu/crab-risk-scan/issues/8
[i9]: https://github.com/jarhu/crab-risk-scan/issues/9
