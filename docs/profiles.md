# Policy profiles

A policy profile maps the CRAB findings and coverage of one report to the control identifiers of an external container benchmark. Profiles are opt-in, offline and recomputed from the report alone. They help a team see which findings relate to which control and where CRAB has no evidence at all.

A profile result is **not a compliance determination**. CRAB checks files, image archives and saved Docker Bench results, never a running host. A control without findings means only that the evidence named in the result showed nothing for the rules mapped to that control. A profile has no overall pass.

| Profile ID | Revision | Source | Controls |
|---|---|---|---|
| `cis-docker-1.6.0` | 1 | [CIS Docker Benchmark](https://www.cisecurity.org/benchmark/docker) v1.6.0, numbered as Docker Bench for Security 1.6.0 reports it | Sections 1 to 7 |
| `owasp-docker-2026-12-05` | 1 | [OWASP Docker Security Cheat Sheet](https://github.com/OWASP/CheatSheetSeries/blob/37d7d00051a92703698d026a7050ac01242f8feb/cheatsheets/Docker_Security_Cheat_Sheet.md) at commit `37d7d00` | `RULE-0` to `RULE-13` and `RULE-5a` |

## Licence notice

The profile data in `crab_risk_scan/profile_data/` contains control identifiers, links and text written by the CRAB project: a short topic label, the evidence mapping and remediation for CRAB's own findings. That text is licensed under Apache-2.0 with CRAB. It does not reproduce, paraphrase or summarize the CIS Benchmark or the OWASP Cheat Sheet. Read the controls themselves at the source; the CIS terms of use and the OWASP licence (CC BY-SA 4.0) govern those documents. Every report that carries a profile repeats the data file's `notice`.

## Selecting profiles

```sh
crab-risk-scan scan ./checkout --profile cis-docker-1.6.0 --profile owasp-docker-2026-12-05
crab-risk-scan ci . --policy .crab/policy.json --profile cis-docker-1.6.0
crab-risk-scan gate report.json --profile cis-docker-1.6.0
```

`--profile ID` is repeatable on `scan`, `ci` and `gate` and takes an exact profile ID. An unknown ID exits 2 with `unknown profile; expected one of: ...`. A profile named in the policy's [`profiles` thresholds](#thresholds) is evaluated without the flag. A saved report keeps its profiles: `gate` and `report` recompute or render them without the flag. Without `--profile` and thresholds the report, its renderings and the exit status do not change.

## Control results

| Status | Meaning |
|---|---|
| `findings` | At least one unsuppressed finding matches a rule mapped to the control |
| `no_findings_in_scope` | No unsuppressed finding, and one evidence set of an `automated` control is fully established; `evidence` lists the scopes, targets and checks it rests on |
| `insufficient_evidence` | An `automated` control with no established evidence set, or with a disabled mapped rule; `evidence_gaps` says why |
| `manual_review` | `manual` controls, `partial` controls without findings, and Docker Bench INFO or NOTE results |
| `unsupported` | CRAB has no evidence source for the control |

Findings and evidence are recorded independently: a control can list findings and evidence gaps at once. Each control also lists the fingerprints of its open findings (`findings`) and the number of suppressed ones (`suppressed`). A finding counts for every control that maps its rule, in every selected profile; it is still one finding in the report and the main policy.

Each control has an `assessment`: `automated` (CRAB evidence can establish it), `partial` (CRAB findings relate to it, but CRAB evidence never establishes it), `manual` or `unsupported`.

### Evidence that can establish a control

A control lists alternative evidence sets. One set whose every requirement holds establishes it.

| Requirement | Holds only when |
|---|---|
| `scope` (`container_coverage` key) | The scope is `complete` with at least one target, and any listed Compose hardening check (`--compose-hardening`) was enabled |
| `runtime` (Docker Bench check) | The report has exactly one saved assessment; it is `complete` with no reasons, lists the check in `--docker-bench-expect` and observed it as PASS |
| `image` | Every `--image-archive` was read completely, no requested platform is missing, failed or unsupported, and the `image-config` scope is complete; one clean platform never covers another |
| `checkov` | Never: a Checkov framework row records no per-check result, so it can only produce findings |

A disabled mapped rule (`rules.disabled`) prevents any set from establishing the control. Suppressed findings do not count as findings and do not block a set. A rule removed by a disabled rule cannot be recovered by a later `gate`.

### Evidence gap reasons

Gaps are fixed tokens; the part after `:` names the scope, check, setting or framework from the profile data.

| Reason | Cause |
|---|---|
| `scope_missing:SCOPE`, `scope_skipped:SCOPE`, `scope_partial:SCOPE`, `scope_no_targets:SCOPE` | The coverage scope is absent, skipped (for example no Compose file), partial or has no targets |
| `setting_not_enabled:NAME`, `settings_unreadable:SCOPE` | The Compose hardening check did not run, or the recorded settings are malformed |
| `runtime_missing:CHECK` | No saved assessment observed the check |
| `runtime_multiple:CHECK` | More than one saved assessment; CRAB does not reconcile them |
| `runtime_incomplete:CHECK` | The assessment is partial: stale, future, missing expected checks or manual results |
| `runtime_not_expected:CHECK` | The check was observed but not listed in `--docker-bench-expect` |
| `runtime_warn:CHECK`, `runtime_manual:CHECK` | Docker Bench reported WARN (also a finding) or INFO/NOTE |
| `image_missing`, `image_incomplete` | No image archive, or an archive, platform or image configuration was not read completely |
| `checkov_inconclusive:dockerfile` | The set relies on Checkov, which never establishes a control |
| `rule_disabled` | A rule mapped to the control is disabled in the policy |

## Thresholds

Policy v1 accepts an optional `profiles` object. Every entry pins the mapping revision it was written for.

```json
{"version": 1, "fail_on": "high",
 "profiles": {
   "cis-docker-1.6.0": {"revision": 1, "findings": {"severity": "medium", "max": 0},
                        "insufficient_evidence": {"max": 0}, "controls": ["4.1", "5.4", "5.25"]},
   "owasp-docker-2026-12-05": {"revision": 1, "findings": {"max": 2}}}}
```

| Key | Rule |
|---|---|
| `revision` | Required. A revision other than the installed one, an unknown profile or an unknown control is `invalid_policy` (exit 2), so a CRAB upgrade that changes a mapping cannot silently change what a threshold means |
| `findings` | `max` controls (in `controls`, else all) whose status is `findings` with at least one open finding at or above `severity` (default `unknown`: every severity). Severity is the effective one after `rules.severity` |
| `insufficient_evidence` | `max` controls (in `controls`, else all) with status `insufficient_evidence` |
| `controls` | Optional non-empty list of control IDs the limits apply to |

A count above its limit adds the violation `profile:<id>:findings` or `profile:<id>:insufficient_evidence` with `count` and `limit` to `policy.violations` (exit 1). Profile thresholds ignore `fail_on`, `new_only` and `include_review`, and the main gates ignore profile results. Errors still win: exit 2 over 1. `gate` prints the policy JSON on stdout and one `crab-risk-scan gate: Profile ...` line per evaluated profile on stderr.

## Report fields

The report gains an optional top-level `profiles` array (schema 3); `schema_version` stays 3. Each entry has `id`, `revision`, `sha256` (of the installed data file), `title`, `source`, `notice`, `summary` (control counts per status, `matched_findings` as distinct fingerprints, and the fixed `statement`) and `controls`. Excerpt for a Compose service with `privileged: true` and no Docker Bench assessment:

```json
{"id": "cis-docker-1.6.0", "revision": 1,
 "summary": {"controls": 117, "findings": 2, "no_findings_in_scope": 1, "insufficient_evidence": 85,
             "manual_review": 29, "unsupported": 0, "matched_findings": 1,
             "statement": "Profile results are not a compliance determination."},
 "controls": [
  {"id": "5.4", "topic": "Privileged mode", "assessment": "automated", "status": "findings",
   "findings": ["a8a7c435b5287a57f71f8ab5779d526eb85bbf8f66c1ab9dcca464c283d0319c"], "suppressed": 0,
   "evidence": [{"scope": "compose", "targets": 1}], "evidence_gaps": [], "remediation": "..."},
  {"id": "5.21", "topic": "Seccomp profile", "assessment": "automated", "status": "findings",
   "findings": ["a8a7c435b5287a57f71f8ab5779d526eb85bbf8f66c1ab9dcca464c283d0319c"], "suppressed": 0,
   "evidence": [], "evidence_gaps": ["runtime_missing:5.21"], "remediation": "..."}]}
```

Control 5.21 has a finding and an evidence gap at once: the privileged service turns seccomp off, and only a saved Docker Bench check 5.21 could show the daemon-wide setting. The technical Markdown and HTML reports add a "Policy profiles" section with the counts, one table per status, the remediation, the gaps, the source link and the notice:

```markdown
#### Findings

| Control | Topic | Assessment | Open findings | Suppressed | Evidence | Evidence gaps | Remediation |
|---|---|---|---|---|---|---|---|
| 5.4 | Privileged mode | automated | 1 | 0 | compose scope complete (targets: 1) |  | Remove privileged: true ... |
| 5.21 | Seccomp profile | automated | 1 | 0 |  | runtime\_missing:5.21 | Remove the unconfined seccomp ... |
```

The `ci` console summary prints one line per profile, for example `Profile cis-docker-1.6.0 (revision 1): findings 2, no_findings_in_scope 1, insufficient_evidence 85, manual_review 29, unsupported 0. Profile results are not a compliance determination.` SARIF, CSV, DOCX, Code Quality and VEX outputs are unchanged.

## Limitations

- Controls about the host, the daemon and running containers need a saved [Docker Bench for Security](integrations.md#saved-docker-bench-for-security-evidence) assessment of one host or workload; CRAB never runs it. Several assessments in one report are never reconciled.
- Compose evidence covers the Compose files in the checkout or the one rendered deployment given with `--compose-rendered`, not every container that runs.
- Some CRAB rules cover several controls (for example `CRAB-COMPOSE-003` for every host namespace, `CRAB-COMPOSE-009` for seccomp, AppArmor and SELinux). Their findings appear under each related control.
- Checkov results never establish a control, and image vulnerability findings are not mapped: image patching and scanning controls are `manual` or `unsupported`.
- Image signature and content trust controls are `manual` in revision 1.
- A saved report recomputed by `gate` keeps the evidence it recorded: a disabled rule's findings cannot be recovered, and a report without container coverage establishes nothing.
- A changed mapping ships as a new revision. Thresholds pinned to the old revision then fail with `invalid_policy` until the policy is reviewed and updated.

## Control tables

Generated from the data files by `crab_risk_scan.profiles.control_table`; `tests/test_profiles.py` checks that they match.

### cis-docker-1.6.0

<!-- generated: cis-docker-1.6.0 -->
| Control | Topic | Assessment | Rules | Evidence that can clear it | Limits |
|---|---|---|---|---|---|
| 1.1.1 | Container storage partition | automated | `docker-bench-security/DBS-1.1.1` | Docker Bench 1.1.1 PASS | Needs a saved Docker Bench assessment. |
| 1.1.2 | Daemon control group | automated | `docker-bench-security/DBS-1.1.2` | Docker Bench 1.1.2 PASS | Needs a saved Docker Bench assessment. |
| 1.1.3 | Daemon audit rule | automated | `docker-bench-security/DBS-1.1.3` | Docker Bench 1.1.3 PASS | Needs a saved Docker Bench assessment. |
| 1.1.4 | Containerd state audit | automated | `docker-bench-security/DBS-1.1.4` | Docker Bench 1.1.4 PASS | Needs a saved Docker Bench assessment. |
| 1.1.5 | Docker data audit | automated | `docker-bench-security/DBS-1.1.5` | Docker Bench 1.1.5 PASS | Needs a saved Docker Bench assessment. |
| 1.1.6 | Config folder audit | automated | `docker-bench-security/DBS-1.1.6` | Docker Bench 1.1.6 PASS | Needs a saved Docker Bench assessment. |
| 1.1.7 | Service unit audit | automated | `docker-bench-security/DBS-1.1.7` | Docker Bench 1.1.7 PASS | Needs a saved Docker Bench assessment. |
| 1.1.8 | Containerd socket audit | automated | `docker-bench-security/DBS-1.1.8` | Docker Bench 1.1.8 PASS | Needs a saved Docker Bench assessment. |
| 1.1.9 | Socket unit audit | automated | `docker-bench-security/DBS-1.1.9` | Docker Bench 1.1.9 PASS | Needs a saved Docker Bench assessment. |
| 1.1.10 | Defaults file audit | automated | `docker-bench-security/DBS-1.1.10` | Docker Bench 1.1.10 PASS | Needs a saved Docker Bench assessment. |
| 1.1.11 | Daemon JSON audit | automated | `docker-bench-security/DBS-1.1.11` | Docker Bench 1.1.11 PASS | Needs a saved Docker Bench assessment. |
| 1.1.12 | Containerd config audit | automated | `docker-bench-security/DBS-1.1.12` | Docker Bench 1.1.12 PASS | Needs a saved Docker Bench assessment. |
| 1.1.13 | Sysconfig file audit | automated | `docker-bench-security/DBS-1.1.13` | Docker Bench 1.1.13 PASS | Needs a saved Docker Bench assessment. |
| 1.1.14 | Containerd binary audit | automated | `docker-bench-security/DBS-1.1.14` | Docker Bench 1.1.14 PASS | Needs a saved Docker Bench assessment. |
| 1.1.15 | Shim binary audit | automated | `docker-bench-security/DBS-1.1.15` | Docker Bench 1.1.15 PASS | Needs a saved Docker Bench assessment. |
| 1.1.16 | Shim v1 audit | automated | `docker-bench-security/DBS-1.1.16` | Docker Bench 1.1.16 PASS | Needs a saved Docker Bench assessment. |
| 1.1.17 | Shim v2 audit | automated | `docker-bench-security/DBS-1.1.17` | Docker Bench 1.1.17 PASS | Needs a saved Docker Bench assessment. |
| 1.1.18 | Runc binary audit | automated | `docker-bench-security/DBS-1.1.18` | Docker Bench 1.1.18 PASS | Needs a saved Docker Bench assessment. |
| 1.2.1 | Host hardening | manual | none | none | Manual review only. |
| 1.2.2 | Docker version | manual | none | none | Manual review only. |
| 2.1 | Rootless daemon | manual | none | none | Manual review only. |
| 2.2 | Bridge traffic | automated | `docker-bench-security/DBS-2.2` | Docker Bench 2.2 PASS | Needs a saved Docker Bench assessment. |
| 2.3 | Daemon log level | automated | `docker-bench-security/DBS-2.3` | Docker Bench 2.3 PASS | Needs a saved Docker Bench assessment. |
| 2.4 | Iptables management | automated | `docker-bench-security/DBS-2.4` | Docker Bench 2.4 PASS | Needs a saved Docker Bench assessment. |
| 2.5 | Registry transport | automated | `docker-bench-security/DBS-2.5` | Docker Bench 2.5 PASS | Needs a saved Docker Bench assessment. |
| 2.6 | Storage driver | automated | `docker-bench-security/DBS-2.6` | Docker Bench 2.6 PASS | Needs a saved Docker Bench assessment. |
| 2.7 | Daemon TLS | automated | `docker-bench-security/DBS-2.7` | Docker Bench 2.7 PASS | Needs a saved Docker Bench assessment. |
| 2.8 | Daemon ulimits | manual | none | none | Manual review only. |
| 2.9 | User namespace remap | automated | `docker-bench-security/DBS-2.9` | Docker Bench 2.9 PASS | Needs a saved Docker Bench assessment. |
| 2.10 | Daemon cgroup parent | automated | `docker-bench-security/DBS-2.10` | Docker Bench 2.10 PASS | Needs a saved Docker Bench assessment. |
| 2.11 | Base device size | automated | `docker-bench-security/DBS-2.11` | Docker Bench 2.11 PASS | Needs a saved Docker Bench assessment. |
| 2.12 | Authorization plugin | automated | `docker-bench-security/DBS-2.12` | Docker Bench 2.12 PASS | Needs a saved Docker Bench assessment. |
| 2.13 | Remote logging | automated | `docker-bench-security/DBS-2.13` | Docker Bench 2.13 PASS | Needs a saved Docker Bench assessment. |
| 2.14 | Daemon no-new-privileges | automated | `docker-bench-security/DBS-2.14` | Docker Bench 2.14 PASS | Needs a saved Docker Bench assessment. |
| 2.15 | Live restore | automated | `docker-bench-security/DBS-2.15` | Docker Bench 2.15 PASS | Needs a saved Docker Bench assessment. |
| 2.16 | Userland proxy | automated | `docker-bench-security/DBS-2.16` | Docker Bench 2.16 PASS | Needs a saved Docker Bench assessment. |
| 2.17 | Daemon seccomp profile | manual | none | none | Manual review only. |
| 2.18 | Experimental features | automated | `docker-bench-security/DBS-2.18` | Docker Bench 2.18 PASS | Needs a saved Docker Bench assessment. |
| 3.1 | Service unit owner | automated | `docker-bench-security/DBS-3.1` | Docker Bench 3.1 PASS | Needs a saved Docker Bench assessment. |
| 3.2 | Service unit mode | automated | `docker-bench-security/DBS-3.2` | Docker Bench 3.2 PASS | Needs a saved Docker Bench assessment. |
| 3.3 | Socket unit owner | automated | `docker-bench-security/DBS-3.3` | Docker Bench 3.3 PASS | Needs a saved Docker Bench assessment. |
| 3.4 | Socket unit mode | automated | `docker-bench-security/DBS-3.4` | Docker Bench 3.4 PASS | Needs a saved Docker Bench assessment. |
| 3.5 | Config folder owner | automated | `docker-bench-security/DBS-3.5` | Docker Bench 3.5 PASS | Needs a saved Docker Bench assessment. |
| 3.6 | Config folder mode | automated | `docker-bench-security/DBS-3.6` | Docker Bench 3.6 PASS | Needs a saved Docker Bench assessment. |
| 3.7 | Registry cert owner | automated | `docker-bench-security/DBS-3.7` | Docker Bench 3.7 PASS | Needs a saved Docker Bench assessment. |
| 3.8 | Registry cert mode | automated | `docker-bench-security/DBS-3.8` | Docker Bench 3.8 PASS | Needs a saved Docker Bench assessment. |
| 3.9 | TLS CA owner | automated | `docker-bench-security/DBS-3.9` | Docker Bench 3.9 PASS | Needs a saved Docker Bench assessment. |
| 3.10 | TLS CA mode | automated | `docker-bench-security/DBS-3.10` | Docker Bench 3.10 PASS | Needs a saved Docker Bench assessment. |
| 3.11 | Server cert owner | automated | `docker-bench-security/DBS-3.11` | Docker Bench 3.11 PASS | Needs a saved Docker Bench assessment. |
| 3.12 | Server cert mode | automated | `docker-bench-security/DBS-3.12` | Docker Bench 3.12 PASS | Needs a saved Docker Bench assessment. |
| 3.13 | Server key owner | automated | `docker-bench-security/DBS-3.13` | Docker Bench 3.13 PASS | Needs a saved Docker Bench assessment. |
| 3.14 | Server key mode | automated | `docker-bench-security/DBS-3.14` | Docker Bench 3.14 PASS | Needs a saved Docker Bench assessment. |
| 3.15 | Docker socket owner | automated | `docker-bench-security/DBS-3.15` | Docker Bench 3.15 PASS | Needs a saved Docker Bench assessment. |
| 3.16 | Docker socket mode | automated | `docker-bench-security/DBS-3.16` | Docker Bench 3.16 PASS | Needs a saved Docker Bench assessment. |
| 3.17 | Daemon JSON owner | automated | `docker-bench-security/DBS-3.17` | Docker Bench 3.17 PASS | Needs a saved Docker Bench assessment. |
| 3.18 | Daemon JSON mode | automated | `docker-bench-security/DBS-3.18` | Docker Bench 3.18 PASS | Needs a saved Docker Bench assessment. |
| 3.19 | Defaults file owner | automated | `docker-bench-security/DBS-3.19` | Docker Bench 3.19 PASS | Needs a saved Docker Bench assessment. |
| 3.20 | Defaults file mode | automated | `docker-bench-security/DBS-3.20` | Docker Bench 3.20 PASS | Needs a saved Docker Bench assessment. |
| 3.21 | Sysconfig file mode | automated | `docker-bench-security/DBS-3.21` | Docker Bench 3.21 PASS | Needs a saved Docker Bench assessment. |
| 3.22 | Sysconfig file owner | automated | `docker-bench-security/DBS-3.22` | Docker Bench 3.22 PASS | Needs a saved Docker Bench assessment. |
| 3.23 | Containerd socket owner | automated | `docker-bench-security/DBS-3.23` | Docker Bench 3.23 PASS | Needs a saved Docker Bench assessment. |
| 3.24 | Containerd socket mode | automated | `docker-bench-security/DBS-3.24` | Docker Bench 3.24 PASS | Needs a saved Docker Bench assessment. |
| 4.1 | Container user | automated | `crab/CRAB-CTR-001`, `checkov/CKV_DOCKER_3`, `checkov/CKV_DOCKER_8`, `crab/CRAB-IMG-001`, `docker-bench-security/DBS-4.1` | `image-config` scope complete and every requested image and platform read; or Docker Bench 4.1 PASS | Insufficient evidence when no set is established or a mapped rule is disabled. |
| 4.2 | Base image trust | partial | `crab/CRAB-IMGREF-001`, `crab/CRAB-IMGREF-002`, `crab/CRAB-IMGREF-003`, `checkov/CKV_DOCKER_7` | none | Never cleared by CRAB evidence; review manually. |
| 4.3 | Package minimization | manual | none | none | Manual review only. |
| 4.4 | Image patching | manual | none | none | Manual review only. |
| 4.5 | Content trust | manual | none | none | Manual review only. |
| 4.6 | Image healthcheck | automated | `checkov/CKV_DOCKER_2`, `docker-bench-security/DBS-4.6` | Docker Bench 4.6 PASS; or Checkov `dockerfile` row (never clears) | Needs a saved Docker Bench assessment. |
| 4.7 | Package index updates | partial | `checkov/CKV_DOCKER_5` | none | Never cleared by CRAB evidence; review manually. |
| 4.8 | Setuid binaries | manual | none | none | Manual review only. |
| 4.9 | ADD instructions | partial | `checkov/CKV_DOCKER_4`, `crab/CRAB-BUILD-004` | none | Never cleared by CRAB evidence; review manually. |
| 4.10 | Build secrets | partial | `crab/CRAB-BUILD-001`, `crab/CRAB-BUILD-002`, `crab/CRAB-IMGSEC-private-key`, `crab/CRAB-IMGSEC-github-token`, `crab/CRAB-IMGSEC-aws-access-key`, `crab/CRAB-IMGSEC-credential-assignment` | none | Never cleared by CRAB evidence; review manually. |
| 4.11 | Package verification | partial | `crab/CRAB-BUILD-003`, `crab/CRAB-BUILD-004`, `checkov/CKV2_DOCKER_7`, `checkov/CKV2_DOCKER_8`, `checkov/CKV2_DOCKER_9`, `checkov/CKV2_DOCKER_10`, `checkov/CKV2_DOCKER_11`, `checkov/CKV2_DOCKER_2`, `checkov/CKV2_DOCKER_3`, `checkov/CKV2_DOCKER_4`, `checkov/CKV2_DOCKER_5`, `checkov/CKV2_DOCKER_6`, `checkov/CKV2_DOCKER_12`, `checkov/CKV2_DOCKER_13`, `checkov/CKV2_DOCKER_14`, `checkov/CKV2_DOCKER_15`, `checkov/CKV2_DOCKER_16` | none | Never cleared by CRAB evidence; review manually. |
| 4.12 | Artifact signatures | manual | none | none | Manual review only. |
| 5.1 | AppArmor profile | automated | `crab/CRAB-COMPOSE-009`, `docker-bench-security/DBS-5.1` | Docker Bench 5.1 PASS | Needs a saved Docker Bench assessment. |
| 5.2 | SELinux options | automated | `crab/CRAB-COMPOSE-009`, `docker-bench-security/DBS-5.2` | Docker Bench 5.2 PASS | Needs a saved Docker Bench assessment. |
| 5.3 | Capabilities | automated | `crab/CRAB-COMPOSE-004`, `docker-bench-security/DBS-5.3` | Docker Bench 5.3 PASS | Needs a saved Docker Bench assessment. |
| 5.4 | Privileged mode | automated | `crab/CRAB-COMPOSE-001`, `docker-bench-security/DBS-5.4` | `compose` scope complete; or `compose-rendered` scope complete; or Docker Bench 5.4 PASS | Insufficient evidence when no set is established or a mapped rule is disabled. |
| 5.5 | Host path mounts | automated | `crab/CRAB-COMPOSE-005`, `crab/CRAB-COMPOSE-006`, `docker-bench-security/DBS-5.5` | Docker Bench 5.5 PASS | Needs a saved Docker Bench assessment. |
| 5.6 | SSH daemon | automated | `checkov/CKV_DOCKER_1`, `docker-bench-security/DBS-5.6` | Docker Bench 5.6 PASS | Needs a saved Docker Bench assessment. |
| 5.7 | Low host ports | automated | `docker-bench-security/DBS-5.7` | Docker Bench 5.7 PASS | Needs a saved Docker Bench assessment. |
| 5.8 | Open ports | partial | `docker-bench-security/DBS-5.8` | none | Never cleared by CRAB evidence; review manually. |
| 5.9 | Host network | automated | `crab/CRAB-COMPOSE-003`, `docker-bench-security/DBS-5.9` | Docker Bench 5.9 PASS | Needs a saved Docker Bench assessment. |
| 5.10 | Memory limit | automated | `crab/CRAB-COMPOSE-014`, `docker-bench-security/DBS-5.10` | `compose` scope complete with Compose hardening `memory-limit`; or `compose-rendered` scope complete with Compose hardening `memory-limit`; or Docker Bench 5.10 PASS | Compose evidence needs the listed `--compose-hardening` checks. |
| 5.11 | CPU shares | automated | `docker-bench-security/DBS-5.11` | Docker Bench 5.11 PASS | Needs a saved Docker Bench assessment. |
| 5.12 | Read-only root | automated | `crab/CRAB-COMPOSE-013`, `docker-bench-security/DBS-5.12` | `compose` scope complete with Compose hardening `read-only`; or `compose-rendered` scope complete with Compose hardening `read-only`; or Docker Bench 5.12 PASS | Compose evidence needs the listed `--compose-hardening` checks. |
| 5.13 | Port bind address | automated | `crab/CRAB-COMPOSE-011`, `docker-bench-security/DBS-5.13` | Docker Bench 5.13 PASS | Needs a saved Docker Bench assessment. |
| 5.14 | Restart policy | automated | `docker-bench-security/DBS-5.14` | Docker Bench 5.14 PASS | Needs a saved Docker Bench assessment. |
| 5.15 | Host PID | automated | `crab/CRAB-COMPOSE-003`, `docker-bench-security/DBS-5.15` | Docker Bench 5.15 PASS | Needs a saved Docker Bench assessment. |
| 5.16 | Host IPC | automated | `crab/CRAB-COMPOSE-003`, `docker-bench-security/DBS-5.16` | Docker Bench 5.16 PASS | Needs a saved Docker Bench assessment. |
| 5.17 | Host devices | partial | `crab/CRAB-COMPOSE-007`, `crab/CRAB-COMPOSE-008` | none | Never cleared by CRAB evidence; review manually. |
| 5.18 | Runtime ulimits | manual | none | none | Manual review only. |
| 5.19 | Mount propagation | automated | `docker-bench-security/DBS-5.19` | Docker Bench 5.19 PASS | Needs a saved Docker Bench assessment. |
| 5.20 | Host UTS | automated | `crab/CRAB-COMPOSE-003`, `docker-bench-security/DBS-5.20` | `compose` scope complete; or `compose-rendered` scope complete; or Docker Bench 5.20 PASS | Insufficient evidence when no set is established or a mapped rule is disabled. |
| 5.21 | Seccomp profile | automated | `crab/CRAB-COMPOSE-001`, `crab/CRAB-COMPOSE-009`, `docker-bench-security/DBS-5.21` | Docker Bench 5.21 PASS | Needs a saved Docker Bench assessment. |
| 5.22 | Privileged exec | manual | none | none | Manual review only. |
| 5.23 | Root exec | manual | none | none | Manual review only. |
| 5.24 | Cgroup parent | automated | `docker-bench-security/DBS-5.24` | Docker Bench 5.24 PASS | Needs a saved Docker Bench assessment. |
| 5.25 | No new privileges | automated | `crab/CRAB-COMPOSE-012`, `docker-bench-security/DBS-5.25` | `compose` scope complete with Compose hardening `no-new-privileges`; or `compose-rendered` scope complete with Compose hardening `no-new-privileges`; or Docker Bench 5.25 PASS | Compose evidence needs the listed `--compose-hardening` checks. |
| 5.26 | Runtime health | automated | `docker-bench-security/DBS-5.26` | Docker Bench 5.26 PASS | Needs a saved Docker Bench assessment. |
| 5.27 | Image freshness | manual | none | none | Manual review only. |
| 5.28 | PID limit | automated | `docker-bench-security/DBS-5.28` | Docker Bench 5.28 PASS | Needs a saved Docker Bench assessment. |
| 5.29 | Default bridge | manual | none | none | Manual review only. |
| 5.30 | Host user namespace | automated | `crab/CRAB-COMPOSE-003`, `docker-bench-security/DBS-5.30` | Docker Bench 5.30 PASS | Needs a saved Docker Bench assessment. |
| 5.31 | Docker socket mount | automated | `crab/CRAB-COMPOSE-002`, `crab/CRAB-COMPOSE-006`, `docker-bench-security/DBS-5.31` | Docker Bench 5.31 PASS | Needs a saved Docker Bench assessment. |
| 6.1 | Image cleanup | manual | none | none | Manual review only. |
| 6.2 | Container cleanup | manual | none | none | Manual review only. |
| 7.1 | Swarm mode | automated | `docker-bench-security/DBS-7.1` | Docker Bench 7.1 PASS | Needs a saved Docker Bench assessment. |
| 7.2 | Manager count | automated | `docker-bench-security/DBS-7.2` | Docker Bench 7.2 PASS | Needs a saved Docker Bench assessment. |
| 7.3 | Swarm listener | automated | `docker-bench-security/DBS-7.3` | Docker Bench 7.3 PASS | Needs a saved Docker Bench assessment. |
| 7.4 | Overlay encryption | automated | `docker-bench-security/DBS-7.4` | Docker Bench 7.4 PASS | Needs a saved Docker Bench assessment. |
| 7.5 | Swarm secrets | manual | none | none | Manual review only. |
| 7.6 | Manager auto-lock | automated | `docker-bench-security/DBS-7.6` | Docker Bench 7.6 PASS | Needs a saved Docker Bench assessment. |
| 7.7 | Unlock key rotation | manual | none | none | Manual review only. |
| 7.8 | Node cert rotation | manual | none | none | Manual review only. |
| 7.9 | CA rotation | manual | none | none | Manual review only. |
| 7.10 | Plane separation | manual | none | none | Manual review only. |
<!-- end generated -->

### owasp-docker-2026-12-05

<!-- generated: owasp-docker-2026-12-05 -->
| Control | Topic | Assessment | Rules | Evidence that can clear it | Limits |
|---|---|---|---|---|---|
| RULE-0 | Host and engine updates | manual | none | none | Manual review only. |
| RULE-1 | Daemon socket exposure | partial | `crab/CRAB-COMPOSE-002`, `crab/CRAB-COMPOSE-006`, `docker-bench-security/DBS-2.7`, `docker-bench-security/DBS-5.31` | none | Never cleared by CRAB evidence; review manually. |
| RULE-2 | Non-root user | automated | `crab/CRAB-CTR-001`, `checkov/CKV_DOCKER_3`, `checkov/CKV_DOCKER_8`, `crab/CRAB-IMG-001`, `crab/CRAB-COMPOSE-010`, `docker-bench-security/DBS-4.1` | `image-config` scope complete and every requested image and platform read; or Docker Bench 4.1 PASS | Insufficient evidence when no set is established or a mapped rule is disabled. |
| RULE-3 | Capabilities | partial | `crab/CRAB-COMPOSE-001`, `crab/CRAB-COMPOSE-004`, `docker-bench-security/DBS-5.3`, `docker-bench-security/DBS-5.4` | none | Never cleared by CRAB evidence; review manually. |
| RULE-4 | No new privileges | automated | `crab/CRAB-COMPOSE-012`, `docker-bench-security/DBS-5.25` | `compose` scope complete with Compose hardening `no-new-privileges`; or `compose-rendered` scope complete with Compose hardening `no-new-privileges`; or Docker Bench 5.25 PASS | Compose evidence needs the listed `--compose-hardening` checks. |
| RULE-5 | Container networking | partial | `docker-bench-security/DBS-2.2` | none | Never cleared by CRAB evidence; review manually. |
| RULE-5a | Published ports | partial | `crab/CRAB-COMPOSE-011`, `docker-bench-security/DBS-5.13` | none | Never cleared by CRAB evidence; review manually. |
| RULE-6 | Security modules | partial | `crab/CRAB-COMPOSE-009`, `docker-bench-security/DBS-5.1`, `docker-bench-security/DBS-5.2`, `docker-bench-security/DBS-5.21` | none | Never cleared by CRAB evidence; review manually. |
| RULE-7 | Resource limits | partial | `crab/CRAB-COMPOSE-014`, `crab/CRAB-COMPOSE-015`, `docker-bench-security/DBS-5.10`, `docker-bench-security/DBS-5.11`, `docker-bench-security/DBS-5.14`, `docker-bench-security/DBS-5.28` | none | Never cleared by CRAB evidence; review manually. |
| RULE-8 | Read-only filesystem | partial | `crab/CRAB-COMPOSE-013`, `crab/CRAB-COMPOSE-005`, `docker-bench-security/DBS-5.12` | none | Never cleared by CRAB evidence; review manually. |
| RULE-9 | Pipeline scanning | unsupported | none | none | No CRAB evidence. |
| RULE-10 | Daemon log level | automated | `docker-bench-security/DBS-2.3` | Docker Bench 2.3 PASS | Needs a saved Docker Bench assessment. |
| RULE-11 | Rootless daemon | manual | none | none | Manual review only. |
| RULE-12 | Secret handling | partial | `crab/CRAB-BUILD-001`, `crab/CRAB-BUILD-002`, `crab/CRAB-IMGSEC-private-key`, `crab/CRAB-IMGSEC-github-token`, `crab/CRAB-IMGSEC-aws-access-key`, `crab/CRAB-IMGSEC-credential-assignment` | none | Never cleared by CRAB evidence; review manually. |
| RULE-13 | Supply chain | partial | `crab/CRAB-IMGREF-001`, `crab/CRAB-IMGREF-002`, `crab/CRAB-IMGREF-003`, `crab/CRAB-BUILD-003`, `crab/CRAB-BUILD-004`, `checkov/CKV_DOCKER_7`, `checkov/CKV2_DOCKER_7`, `checkov/CKV2_DOCKER_8`, `checkov/CKV2_DOCKER_9`, `checkov/CKV2_DOCKER_10`, `checkov/CKV2_DOCKER_11` | none | Never cleared by CRAB evidence; review manually. |
<!-- end generated -->

---

[Scanner integrations](integrations.md) · [Report formats](reporting.md) · [CI runner](ci.md) · [Roadmap](roadmap.md)
