# Triage CRAB findings and report the outcome

This guide is for the security team: the reviewers who receive CRAB results, decide what to fix first, approve or reject exceptions and report to engineers and management. It follows one synthetic project from an incoming report to a reviewed disposition, first with the command line and CI artifacts, then on the self-hosted server. The [reporting reference](../reporting.md), [policy, exceptions and gates](../integrations.md#policy-exceptions-and-gates) and the [API reference](../api.md) remain the sources for every format, field and endpoint.

> **Verified revision.** The command-line steps in this guide were run on 9 December 2026 against commit [`d3ed51bc66802959d33eab144373c71d8460870c`](https://github.com/jarhu/crab-risk-scan/commit/d3ed51bc66802959d33eab144373c71d8460870c) (CRAB 0.3.2 plus unreleased changes), with the synthetic inputs in [`examples/triage`](../../examples/triage/) that were added with this guide. CRAB was an editable install of the checkout with the `docx`, `server` and `dev` extras (which include jsonschema), under Python 3.13 on Linux with bash and jq 1.7; the `pip install` line under [Before you start](#before-you-start) was not repeated for this commit. Every other command block ran in order in one bash shell, in a new scratch directory outside the checkout, with the installed `crab-risk-scan` entry point, and printed the output shown below. [`tests/test_triage_guide.py`](../../tests/test_triage_guide.py) runs the same flow and compares every output block below with the generated output. The server statements were verified with FastAPI's TestClient through [`tests/test_triage_guide_server.py`](../../tests/test_triage_guide_server.py), which uploads this flow's reports and checks the comparison, the comparison without a repository URL, credential exception eligibility, the API token refusal, the exceptions export and its justification caveat, and the executive download. They were not verified in a live `serve` and WebUI session; worker jobs were not run. Not exercised: a live server and the WebUI, real engine runs (every scanner result here is a saved synthetic report), a CI platform run, real CISA KEV and EPSS feeds, PostgreSQL, `--dependency-graph`, remediation deadlines and Report Analysis; the statements about the last three come from the code and documentation at that commit. Statements that a feature is missing hold at the verified revision.

## Before you start

The worked example needs a clone, because the installed package does not ship `examples/`. Install CRAB in a trusted environment, then run every command from a scratch directory outside the checkout, so that no file of the scanned target lands on the Python import path:

```bash
REPO=/path/to/crab-risk-scan
python -m pip install -e "${REPO}[docx,server,dev]"
WORK=$(mktemp -d)
cd "$WORK"
unset CRAB_CREDENTIAL_KEY
```

Every later command uses `"$REPO/examples/triage/..."` for inputs and `"$WORK/..."` for outputs. You also need jq. Without the `docx` extra, write `.md` or `.html` instead of `.docx` in [step 10](#10-export-a-technical-report-and-a-management-summary). The [remediation worklist](#5-prioritize) needs jsonschema (the `remediation` extra).

| File in `examples/triage` | Stands in for |
|---|---|
| `app.js.txt` | Browser code in which a URL fragment reaches `innerHTML`. The checkout keeps it as inert text; step 1 copies it to `app.js` in `$WORK`. |
| `bandit-base.json`, `bandit-head.json` | Saved Bandit reports before and after the fix |
| `opengrep.json` | A saved Opengrep 2.0.0 report with a source-to-sink trace |
| `trivy-base.json`, `trivy-head.json` | Saved Trivy filesystem reports for a synthetic `package-lock.json`. `CVE-2099-0001` is synthetic, not a real advisory. |
| `kev.json`, `epss.csv` | Synthetic CISA KEV and EPSS files that list only `CVE-2099-0001` |
| `exceptions.json` | Three reviewed exceptions in exceptions version 2 |
| `gitleaks.json` | A saved Gitleaks report with no secret value |

## Work through a synthetic project

### 1. Set up the worked example

```bash
cp -R "$REPO/examples/demo" "$WORK/app"
cp "$REPO/examples/triage/app.js.txt" "$WORK/app/app.js"
```

`$WORK/app` now holds `client.py` (an unverified TLS context), `Dockerfile` (a final stage that runs as root) and `app.js`. The directory name `app` becomes the report's `target`, which comparisons use together with the repository URL.

### 2. Scan the base revision

```bash
crab-risk-scan scan "$WORK/app" --engines none \
  --repository https://git.example.com/demo/app --revision r1 --branch main \
  --bandit "$REPO/examples/triage/bandit-base.json" \
  --opengrep "$REPO/examples/triage/opengrep.json" \
  --trivy "$REPO/examples/triage/trivy-base.json" \
  --kev "$REPO/examples/triage/kev.json" --epss "$REPO/examples/triage/epss.csv" \
  --output-dir "$WORK/r1"
echo "exit $?"
```

```text
exit 1
```

`--engines none` runs only CRAB's built-in checks and imports the three saved reports. `$WORK/r1` holds `report.json`, `.sarif`, `.md`, `.html` and `.csv`. Exit 1 means the policy failed; exit 2 would mean the report has errors and is incomplete ([exit status](../ci.md#exit-status)). Read the JSON report, not only the exit status.

### 3. Read three kinds of finding

```bash
jq -c '.findings[] | {producer, rule, kind, severity, original_severity, confidence, path, line, data_flow,
  purl: .package.purl, fixed_version, kev, epss: .epss.score} | with_entries(select(.value != null))' \
  "$WORK/r1/report.json"
```

```text
{"producer":"opengrep","rule":"crab-browser-html-flow","kind":"vulnerability","severity":"high","original_severity":"ERROR","path":"app.js","line":2,"data_flow":[{"path":"app.js","line":1},{"path":"app.js","line":2}]}
{"producer":"trivy","rule":"CRAB-DEMO-001","kind":"vulnerability","severity":"high","original_severity":"HIGH","path":"package-lock.json","purl":"pkg:npm/crab-demo-leaf@1.0.0"}
{"producer":"crab","rule":"CRAB-CTR-001","kind":"review","severity":"medium","original_severity":"medium","path":"Dockerfile","line":2}
{"producer":"bandit","rule":"B323","kind":"vulnerability","severity":"medium","original_severity":"MEDIUM","confidence":"HIGH","path":"client.py","line":4}
{"producer":"crab","rule":"CRAB-PY-001","kind":"review","severity":"medium","original_severity":"medium","path":"client.py","line":4}
{"producer":"trivy","rule":"CVE-2099-0001","kind":"vulnerability","severity":"medium","original_severity":"MEDIUM","path":"package-lock.json","purl":"pkg:npm/crab-demo-root@2.0.0","fixed_version":"2.0.1","kev":true,"epss":0.42}
```

The six findings show three kinds of evidence:

| | Review signal | Traced code finding | Dependency advisory |
|---|---|---|---|
| Example | `crab/CRAB-PY-001` at `client.py:4` | `opengrep/crab-browser-html-flow` at `app.js:2` | `trivy/CVE-2099-0001` in `crab-demo-root` 2.0.0, `trivy/CRAB-DEMO-001` in `crab-demo-leaf` 1.0.0 |
| `kind` | `review` | `vulnerability` | `vulnerability` |
| What it shows | A call spelled `ssl._create_unverified_context(...)` | A browser input (`location.hash`, line 1) reaches an HTML sink (`innerHTML`, line 2) | An installed package version in `package-lock.json` matches an advisory |
| What it does not show | That the context protects a real connection, or calls through an alias | Runtime receiver types, user control in a deployment or exploitability | That the vulnerable code runs or how the manifest pulls the package in |
| Decide | With the code owner: fix, or record an exception with a reason | Fix the sink, or sanitize the final HTML | Upgrade, or record a `not_affected` exception with a justification |
| Reference | [CRAB-native source checks](../detection-rules.md#crab-native-source-checks) | [Bundled Opengrep rules](../detection-rules.md#bundled-opengrep-rules), [XSS prevention contexts](../detection-rules.md#xss-prevention-contexts) | [Advisory feeds](../detection-rules.md#upstream-managed-catalogs-and-advisory-feeds) |

The same Opengrep rule without a valid trace is only a review. `crab/CRAB-CTR-001` is another review signal ([Docker and Compose](../detection-rules.md#docker-and-compose)), and `bandit/B323` reports the same TLS call as `CRAB-PY-001`. Reachability evidence for Python advisories ([#43](https://github.com/jarhu/crab-risk-scan/issues/43)) is not available at the verified revision, and no open issue covers other ecosystems, such as npm in this example. Manifest-to-package paths come only from a CycloneDX dependency graph that you supply for each manifest: `scan --dependency-graph MANIFEST BOM.json` adds them to the JSON report and the finding detail ([dependency paths in scan reports](../reporting.md#dependency-paths-in-scan-reports)), and the remediation worklist in [step 5](#5-prioritize) takes the same BOM with `--inventory`. Without such a graph CRAB derives no paths.

| Field | How to read it |
|---|---|
| `producer`, `producer_version`, `rule_pack` | Who reported the finding. `crab` with rule pack `pinch-v1` is a built-in source or Dockerfile check, as in this example; CRAB's license policy finding uses rule pack `policy`. Saved reports often lack a version or rule pack: the Bandit import has neither. |
| `kind` | `review` marks code a person should examine: CRAB's own checks and bundled Opengrep rules without a valid trace. `vulnerability` comes from advisories and from other engine rules. It is not stronger evidence: `B323` and `CRAB-PY-001` flag the same call. By default both kinds fail the policy. |
| `severity`, `original_severity` | CRAB's normalized level and the producer's own value. A policy's `rules.severity` override changes `severity` only. Gitleaks reports none, so CRAB assigns one per rule ([secrets severity](../coverage.md#secrets-severity)). |
| `confidence` | Only Bandit supplies it. It appears in the JSON report and the WebUI finding drawer, not in Markdown, HTML, CSV, SARIF or DOCX. |
| `data_flow` | The Opengrep trace from source to sink, as paths and lines. It appears in the JSON report and as SARIF `codeFlows`, not in the other reports or the WebUI. |
| `package`, `fixed_version`, `kev`, `epss` | Package identity, the first fixed version Trivy recorded, which can be on another release line ([#149](https://github.com/jarhu/crab-risk-scan/issues/149)), and the enrichment from the KEV and EPSS files |
| `cwe`, `inputs` | CWE identifiers, and the numbers of the `imports` entries that supplied the finding |
| `fingerprint` | The identity that exceptions, baselines and server history use. Source fingerprints hash the producer, rule, path and the flagged lines' content, so inserting unrelated lines keeps them ([observations](../architecture.md#observations-groups-and-inventory)). |

The [retained producer fields](../coverage.md#retained-producer-fields) list what CRAB keeps from each producer.

### 4. Check what the scan covered

```bash
jq -c '.imports[] | {input, producer, origin, status, producer_version}' "$WORK/r1/report.json"
jq -c '{files_scanned}' "$WORK/r1/report.json"
```

```text
{"input":1,"producer":"bandit","origin":"report","status":"imported","producer_version":null}
{"input":2,"producer":"opengrep","origin":"report","status":"imported","producer_version":"2.0.0"}
{"input":3,"producer":"trivy","origin":"report","status":"imported","producer_version":"0.72.0"}
{"files_scanned":2}
```

- `imported` means CRAB parsed a saved report. It says nothing about what the producer ran, on which files, with which rules ([saved-report imports](../integrations.md#saved-report-imports)). An engine that CRAB ran itself has origin `engine` and status `complete`, `partial`, `failed` or `skipped`.
- `files_scanned` counts the files that CRAB's built-in checks read: `client.py` and `Dockerfile`. They do not read JavaScript, so only the imported Opengrep report covers `app.js`.
- The Markdown report of this scan says `Coverage is complete.`, and the management summary in step 10 says `3 of 3 inputs complete`. Both count a parsed saved report as complete. Check the Origin column of the Coverage table before you repeat either statement.
- Even `complete` is the producer's run status, not proof that every dependency or file was examined ([cross-cutting coverage](../coverage.md#cross-cutting-coverage)).

### 5. Prioritize

```bash
awk '/^## Prioritized findings/{p=1} /^## Recommendations/{p=0} p' "$WORK/r1/report.md"
jq -c '.policy | {actionable, include_review, violations}' "$WORK/r1/report.json"
```

```text
## Prioritized findings

Order: known exploited and malicious first, then severity, EPSS and CVSS.

| # | Severity | Finding | Location | Signals | Fix |
|---|---|---|---|---|---|
| 1 | Medium | CVE-2099-0001 in crab-demo-root 2.0.0 | package-lock.json | KEV, EPSS 0.42 | Upgrade to 2.0.1 |
| 2 | High | opengrep/crab-browser-html-flow | app.js:2 |  |  |
| 3 | High | CRAB-DEMO-001 in crab-demo-leaf 1.0.0 | package-lock.json |  |  |
| 4 | Medium | crab/CRAB-CTR-001 | Dockerfile:2 |  |  |
| 5 | Medium | bandit/B323 | client.py:4 |  |  |
| 6 | Medium | crab/CRAB-PY-001 | client.py:4 |  |  |

{"actionable":6,"include_review":true,"violations":[{"gate":"severity","count":6},{"gate":"kev","count":1}]}
```

The medium advisory comes first because KEV lists it: known exploited and malicious findings rank above severity, then EPSS and CVSS break ties ([shared content](../reporting.md#shared-content)). Without `--policy`, the default policy fails on every unsuppressed finding, review signals included, and the KEV gate counts the listed advisory again. A [policy file](../integrations.md#policy-exceptions-and-gates) can raise the threshold, set `include_review: false` or add an EPSS gate.

For dependency work, render the worklist, which groups advisories by package and reported fix:

```bash
crab-risk-scan remediation "$WORK/r1/report.json" --format markdown --output "$WORK/r1-remediation.md"
echo "exit $?"
grep -E '^(## |### |- |Dependency paths)' "$WORK/r1-remediation.md"
```

```text
exit 0
- Policy violation: severity (6)
- Policy violation: kev (1)
## package-lock.json: crab-demo-leaf 1.0.0 (npm)
Dependency paths: not supplied.
### Manual review: no single recorded version
- No fixed version recorded.
## package-lock.json: crab-demo-root 2.0.0 (npm)
Dependency paths: not supplied.
### Manual review: 2.0.1
- Trivy may have recorded only the first of several release lines.
```

Exit 0 means the export succeeded, not that the policy passed. Neither advisory becomes an automatic upgrade: one has no fix, and Trivy's single fixed version cannot establish the release line ([worklist results](../reporting.md#dependency-remediation-worklist)). The worklist sorts packages by manifest and package, not by KEV or severity, so take the order of work from the prioritized table above.

`Dependency paths: not supplied.` means the command received no inventory for that manifest. Add `--inventory package-lock.json BOM.json` with a CycloneDX inventory of that manifest and revision, and the worklist lists how the installed package is reached. CRAB cannot check that the BOM belongs to the manifest, and a path never verifies that a parent upgrade fixes the advisory ([dependency remediation worklist](../reporting.md#dependency-remediation-worklist)). To record the same paths in the scan report, pass the BOM to `scan` or `ci` with `--dependency-graph package-lock.json BOM.json` ([dependency paths in scan reports](../reporting.md#dependency-paths-in-scan-reports)). Remediation deadlines exist only on the server, not in command-line reports ([Troubleshooting and limits](#troubleshooting-and-limits)).

### 6. Deduplicate without losing observations

```bash
jq -c '{findings: (.findings | length), groups: (.groups | length), actionable: .policy.actionable}' "$WORK/r1/report.json"
jq -c '.groups[] | select(.observations | length > 1) | .observations' "$WORK/r1/report.json"
```

```text
{"findings":6,"groups":5,"actionable":6}
["1fa5a64d0eca8a0447b10388e384d006823f4c3cf7d7ac18972a325287c5e633","4a2ab9741983494255f37237252fc874054b865bad624e939c3e13dc0605fffe"]
```

The multi-member group holds `crab/CRAB-PY-001` and `bandit/B323`: two producers flagged the same file and byte extent. Grouping links them but removes nothing, so the gate still counts six findings in five groups ([#132](https://github.com/jarhu/crab-risk-scan/issues/132)). Exceptions also work per fingerprint: accepting `CRAB-PY-001` leaves `B323` open.

| Unit | What it is | Where |
|---|---|---|
| Observation | One producer's finding with one fingerprint. Gates, exceptions, comparisons and per-finding exports count observations. | `findings[]` |
| Correlation group | Observations of one issue: the TLS pair `crab/CRAB-PY-001` and `bandit/B323` on the same byte extent (the only source pair CRAB correlates), or the same package URL and version in the same manifest or image with equal advisory IDs or aliases. The group carries the highest member severity. | `groups[]` |
| Remediation action | One package in one manifest, with one or more proposed changes, the advisories each addresses and the observations behind them | `crab-risk-scan remediation` |

### 7. Review exceptions and their expiry

[`exceptions.json`](../../examples/triage/exceptions.json) records three reviewed decisions. This entry declares the leaf package not affected:

```json
{
  "fingerprint": "42934defd0da2b185de5355e256a9ac00cbefd9ed5ec66084456321587c6025c",
  "status": "not_affected",
  "justification": "code_not_reachable",
  "reason": "Synthetic example: the application never calls the affected function of crab-demo-leaf.",
  "reviewer": "security-team",
  "expires": "2099-12-31",
  "ticket": "SEC-1002"
}
```

| Field | Rule ([exceptions v2](../../crab_risk_scan/schemas/exceptions-v2.schema.json)) | VEX `analysis` |
|---|---|---|
| `status: accepted` | The risk is accepted and the component stays affected | `exploitable`, response `will_not_fix` |
| `status: false_positive` | The finding is wrong | `false_positive` |
| `status: not_affected` | Requires `justification`, one of the CycloneDX VEX justifications. Any other status rejects a justification. | `not_affected` with the justification |
| `reason`, `reviewer` | Required | |
| `expires` | Optional `YYYY-MM-DD`. The exception stops suppressing on that date. | `in_triage` once expired |
| `ticket` | Optional reference to your tracker | |

The other two entries accept the root user in the Dockerfile until 2000-01-01 and mark a fingerprint that matches nothing as a false positive. The dates are artificial: 2000-01-01 is always past and 2099-12-31 always ahead, so the example does not change with the calendar. Re-evaluate the saved report with the file:

```bash
crab-risk-scan gate "$WORK/r1/report.json" --exceptions "$REPO/examples/triage/exceptions.json"
echo "exit $?"
```

```text
{
  "passed": false,
  "source": "default",
  "minimum_severity": "unknown",
  "new_only": false,
  "include_review": true,
  "actionable": 5,
  "suppressed": 1,
  "disabled_findings": 0,
  "violations": [
    {
      "gate": "severity",
      "count": 5
    },
    {
      "gate": "kev",
      "count": 1
    }
  ],
  "expired_exceptions": [
    {
      "fingerprint": "347555fe5bce8480b9959ba1034a7c216e35927b993b60334960a3c02d55e1bc",
      "expires": "2000-01-01"
    }
  ],
  "stale_exceptions": [
    "fcbcef47297348e289eebd023a0299f0b43e5b9115d4ec302228086f0fa5ba00"
  ]
}
exit 1
```

| Result | Meaning | Action |
|---|---|---|
| `suppressed: 1` | The `not_affected` entry suppresses `trivy/CRAB-DEMO-001`, so 5 of 6 findings remain actionable | Re-review before it expires |
| `expired_exceptions` | The entry for `crab/CRAB-CTR-001` expired, so that finding counts again | Review again and renew with a new date, or fix |
| `stale_exceptions` | The entry matches no finding in this report | Find out why before you delete it: the code was fixed, the flagged lines or path changed, or the producer did not run. A stale entry is not evidence of a fix. |

`gate` prints only the policy result. `report` has no `--exceptions` option and renders the exceptions saved in the report, so a rendered report reflects new exceptions only after a rescan with `--exceptions` (step 9) or a server download. Read `expired_exceptions` and `stale_exceptions` from every gate and report; they are your review queue.

### 8. Review credential exceptions

Credential findings (all `secrets` findings, Bandit B105, B106 and B107, and `crab/CRAB-BUILD-002`) accept exceptions only when the scan had a credential key (`CRAB_CREDENTIAL_KEY`) and could read the flagged lines ([credential identity](../integrations.md#credential-identity)). Use a directory that holds only a placeholder credential, so the gate depends on that finding alone. First without a key:

```bash
mkdir -p "$WORK/cred/app"
printf 'API_KEY=placeholder-not-a-real-key\n' > "$WORK/cred/app/settings.env"
crab-risk-scan scan "$WORK/cred/app" --engines none \
  --repository https://git.example.com/demo/cred --revision c1 \
  --gitleaks "$REPO/examples/triage/gitleaks.json" --output "$WORK/cred/keyless.json"
echo "exit $?"
jq -c '.credential_identity' "$WORK/cred/keyless.json"
jq '{version: 2, exceptions: [{fingerprint: .findings[0].fingerprint, status: "accepted",
  reason: "Synthetic example: placeholder value.", reviewer: "security-team", expires: "2099-12-31"}]}' \
  "$WORK/cred/keyless.json" > "$WORK/cred/keyless-exceptions.json"
crab-risk-scan gate "$WORK/cred/keyless.json" --exceptions "$WORK/cred/keyless-exceptions.json" \
  | jq -c '{actionable, suppressed, stale_exceptions}'
echo "exit ${PIPESTATUS[0]}"
```

```text
crab-risk-scan scan: warning: Credential identity: 1 credential finding without an identity (CRAB_CREDENTIAL_KEY is not set); exceptions and baselines cannot match them
exit 1
{"key":"missing","unidentified":1}
{"actionable":1,"suppressed":0,"stale_exceptions":["4ac94a10631f624047a74edd9a7608e9022c0356ef23d419eabb703ad80a8358"]}
exit 1
```

The exception names the finding's own fingerprint, yet it is listed as stale and the gate still fails: a finding without a credential identity is never eligible. Now generate a key for this example, rescan and build the exception from the new report:

```bash
export CRAB_CREDENTIAL_KEY=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
crab-risk-scan scan "$WORK/cred/app" --engines none \
  --repository https://git.example.com/demo/cred --revision c1 \
  --gitleaks "$REPO/examples/triage/gitleaks.json" --output "$WORK/cred/keyed.json"
echo "exit $?"
jq -c '.findings[0] | {fingerprint, credential_identity}' "$WORK/cred/keyed.json"
jq '{version: 2, exceptions: [{fingerprint: .findings[0].fingerprint, status: "accepted",
  reason: "Synthetic example: placeholder value.", reviewer: "security-team", expires: "2099-12-31"}]}' \
  "$WORK/cred/keyed.json" > "$WORK/cred/exceptions.json"
crab-risk-scan gate "$WORK/cred/keyed.json" --exceptions "$WORK/cred/exceptions.json"
echo "exit $?"
unset CRAB_CREDENTIAL_KEY
```

```text
exit 1
{"fingerprint":"<fingerprint>","credential_identity":"hmac-sha256-v1"}
{
  "passed": true,
  "source": "default",
  "minimum_severity": "unknown",
  "new_only": false,
  "include_review": true,
  "actionable": 0,
  "suppressed": 1,
  "disabled_findings": 0,
  "violations": [],
  "expired_exceptions": [],
  "stale_exceptions": []
}
exit 0
```

`<fingerprint>` differs on every run, because the keyed fingerprint is an HMAC over the flagged line with the generated key. The scan still exits 1 because it ran without the exception; the gate with the exception passes. A keyed fingerprint changes with the key, so:

- Use one key for every scanner of a project and keep it in a secret store ([CI usage](../ci.md#usage)). Never commit it or reuse a published one. On the self-hosted server, all workers of a deployment share one key and apply it to every project they serve, so every CI runner that uploads to any project on that server needs that key too. Separate keys per project need separate server deployments ([workers](../server.md#workers)).
- After a key is lost or rotated, review the credential exceptions again and take a new baseline. A comparison between scans with different keys can list a credential that is still present as fixed ([#195](https://github.com/jarhu/crab-risk-scan/issues/195)).
- A placeholder or test value needs the same review as a real credential: a pattern match does not validate a credential, and an exception does not rotate one.

### 9. Apply the fix and compare scans

A comparison is only as trustworthy as its base report. Take the base from a protected source, such as the artifact of the last default-branch run or a server export, never from the branch, pull request or checkout under review ([trusted baselines](../ci.md#trusted-baselines)). Here the base is `$WORK/r1/report.json`.

Fix the TLS context, then scan again with the head reports, the reviewed exceptions and the base:

```bash
printf 'import ssl\n\n# Illustrative source for static analysis.\ncontext = ssl.create_default_context()\n' \
  > "$WORK/app/client.py"
crab-risk-scan scan "$WORK/app" --engines none \
  --repository https://git.example.com/demo/app --revision r2 --branch main \
  --bandit "$REPO/examples/triage/bandit-head.json" \
  --opengrep "$REPO/examples/triage/opengrep.json" \
  --trivy "$REPO/examples/triage/trivy-head.json" \
  --kev "$REPO/examples/triage/kev.json" --epss "$REPO/examples/triage/epss.csv" \
  --exceptions "$REPO/examples/triage/exceptions.json" \
  --new-since "$WORK/r1/report.json" --output-dir "$WORK/r2"
echo "exit $?"
awk '/^## Comparison/{p=1} /^## Prioritized findings/{p=0} p' "$WORK/r2/report.md"
```

```text
exit 1
## Comparison

Base revision: r1. New: 0. Unchanged: 3. Fixed: 1. Unverified: 2.

Fixed since the base report:

| Severity | Category | Rule | Location | Fingerprint |
|---|---|---|---|---|
| Medium | Static analysis | crab/CRAB-PY-001 | client.py:4 | 1fa5a64d0eca |

Missing comparable coverage:

| Severity | Category | Rule | Location | Fingerprint |
|---|---|---|---|---|
| High | Dependencies | trivy/CRAB-DEMO-001 | package-lock.json | 42934defd0da |
| Medium | Static analysis | bandit/B323 | client.py:4 | 4a2ab9741983 |
```

Three findings are absent from r2, but only one is a verified fix. CRAB's built-in check ran on both revisions with the same version, so the absence of `CRAB-PY-001` is evidence. `B323` and `CRAB-DEMO-001` vanished from saved reports, which can never prove an absence; they are `unverified`. The policy still fails on the three unchanged findings. Unchanged findings match by fingerprint and do not need comparable coverage.

| A missing finding stays unverified when | In this example |
|---|---|
| Its producer was a saved-report import | `bandit/B323`, `trivy/CRAB-DEMO-001` |
| An engine run is not `complete` on both sides, its version or rule pack differs, the head covers fewer targets, or the producer has more than one import on either side. `trivy-image` results compare only through the image comparison. | Not shown |
| The head report has errors from that producer, or an error without a producer or path. An error with a path but no producer blocks the built-in checks. | Not shown |
| The scan has no repository URL, or the repository URL or target directory name differs from the base | The counterexample below |
| A built-in parser family was skipped or only partly evaluated, the CRAB version differs, or a policy disabled the rule | Not shown |
| It is a credential finding without a credential identity | Step 8 |
| It is a license policy finding, a Docker Bench result or an image-reference finding (`CRAB-IMGREF-*`): these are never verified | Not shown |
| It is a container image or rendered Compose finding without comparable image or Compose evidence | Not shown |

Real engine runs with `complete` status, one import per producer on each side, the same version and rule pack, and no errors can produce `fixed` for their findings. The other way round, a `fixed` entry for a credential is only as good as the key: a changed or missing key can produce a false fix ([#195](https://github.com/jarhu/crab-risk-scan/issues/195)).

The reviewed exceptions now read differently:

```bash
awk '/^## Expired and stale exceptions/{p=1} /^## Errors/{p=0} p' "$WORK/r2/report.md"
```

```text
## Expired and stale exceptions

Expired exceptions no longer suppress their findings:

| Fingerprint | Expired |
|---|---|
| 347555fe5bce8480b9959ba1034a7c216e35927b993b60334960a3c02d55e1bc | 2000-01-01 |

Stale exceptions match no finding in this report:

- 42934defd0da2b185de5355e256a9ac00cbefd9ed5ec66084456321587c6025c
- fcbcef47297348e289eebd023a0299f0b43e5b9115d4ec302228086f0fa5ba00
```

The `not_affected` entry for `CRAB-DEMO-001` is now stale because the head Trivy report no longer lists the advisory. Keep it until a comparable scan verifies the change; the comparison above says the absence is unverified. The Recommendations of the Markdown, HTML and DOCX reports nevertheless say "Remove stale exceptions. They match no current finding." Check the comparison first, and keep an entry whose finding is listed as unverified.

The repository URL matters. Repeat the scan with the same inputs but without `--repository`, and compare both results:

```bash
crab-risk-scan scan "$WORK/app" --engines none --revision r2 --branch main \
  --bandit "$REPO/examples/triage/bandit-head.json" \
  --opengrep "$REPO/examples/triage/opengrep.json" \
  --trivy "$REPO/examples/triage/trivy-head.json" \
  --kev "$REPO/examples/triage/kev.json" --epss "$REPO/examples/triage/epss.csv" \
  --exceptions "$REPO/examples/triage/exceptions.json" \
  --new-since "$WORK/r1/report.json" --output "$WORK/r2-norepo.json"
echo "exit $?"
for r in "$WORK/r2/report.json" "$WORK/r2-norepo.json"; do
  jq -c '.comparison | {new, unchanged, fixed: [.fixed[] | "\(.producer)/\(.rule)"],
    unverified: [.unverified[] | "\(.producer)/\(.rule)"]}' "$r"
done
```

```text
exit 1
{"new":0,"unchanged":3,"fixed":["crab/CRAB-PY-001"],"unverified":["trivy/CRAB-DEMO-001","bandit/B323"]}
{"new":3,"unchanged":0,"fixed":[],"unverified":["opengrep/crab-browser-html-flow","trivy/CRAB-DEMO-001","crab/CRAB-CTR-001","bandit/B323","crab/CRAB-PY-001","trivy/CVE-2099-0001"]}
```

Without a repository URL CRAB cannot tell that both reports describe the same project: every current finding is new and every base finding unverified, including the real fix. A policy with `new_only` would then gate on all findings. Pass the same `--repository` and scan the same directory name for the base and every later scan; `ci` takes the URL from the CI platform ([trusted baselines](../ci.md#trusted-baselines)).

### 10. Export a technical report and a management summary

Render each audience's report in its own call. `--template` applies to every Markdown, HTML and DOCX output of one call ([templates](../reporting.md#templates)), although `crab-risk-scan report --help` describes it as a "DOCX template for docx outputs".

```bash
crab-risk-scan report "$WORK/r2/report.json" --output "$WORK/technical.html" --output "$WORK/technical.docx"
echo "exit $?"
crab-risk-scan report "$WORK/r2/report.json" --template executive \
  --output "$WORK/summary.docx" --output "$WORK/summary.md"
echo "exit $?"
head -n 1 "$WORK/summary.md"
awk '/^## Key metrics/{p=1} /^## Top risks/{p=0} p' "$WORK/summary.md"
```

```text
exit 0
exit 0
# Security summary: app
## Key metrics

| Metric | Value |
|---|---|
| Open findings | 3 |
| Critical and high | 1 |
| Known exploited (KEV) | 1 |
| Malicious packages | 0 |
| Exposed secrets | 0 |
| Fix available | 1 |
| New since base | 0 |
| Suppressed by exception | 0 |
| Scanner coverage | 3 of 3 inputs complete |
```

`report` exits 0 when it writes the files, whatever the policy says. The technical report carries the comparison under different labels per format:

| Format | Verified fixes | Unverified absences |
|---|---|---|
| Markdown | "Fixed since the base report" table | "Missing comparable coverage" table |
| DOCX | "Fixed" table | "Missing comparable coverage" table |
| HTML | Table of fixed findings | Only the count in "Unverified: 2" |

Give engineers the Markdown or DOCX technical report, or the JSON, when they need to see which absences are unverified. For other tools, `$WORK/r2/report.sarif` already carries traced findings as `codeFlows` ([SARIF details](../reporting.md#sarif-details)), and `--output "$WORK/report.vex.json"` adds CycloneDX VEX, in which exception statuses become VEX analysis ([Code Quality and VEX](../reporting.md#code-quality-and-vex)).

## What each audience can conclude

| Output | The reader can conclude | The reader cannot conclude |
|---|---|---|
| Management summary (executive Markdown, HTML or DOCX) | Posture, the open total and the critical-and-high count, KEV and malicious counts, the stored policy result, how many findings are new since the base, the top risks by area and counts of expired and stale exceptions | Counts for each severity (in the technical report), which findings were fixed or remain unverified, where any finding is, which exception applies, or whether coverage was real: `3 of 3 inputs complete` counts parsed saved reports. With incomplete coverage the posture is a lower bound. Its "Remove stale exceptions" recommendation does not mean the findings were fixed ([step 9](#9-apply-the-fix-and-compare-scans)). |
| Technical report (Markdown, DOCX, HTML) | Each open finding with location, rule, kind and fingerprint, the comparison, coverage per input, applied, expired and stale exceptions, and errors | Confidence (JSON and WebUI only), data-flow steps (JSON and SARIF only), and in HTML which absences are unverified |
| JSON report, WebUI, SARIF and VEX | The JSON report has every field, including `confidence`, `data_flow`, `inputs`, groups and the full policy result. The WebUI finding drawer shows confidence, history and recorded dependency paths but not the data flow; SARIF carries the data flow as `codeFlows`, and VEX the exception decisions for dependency findings. | Reachability of Python advisories ([#43](https://github.com/jarhu/crab-risk-scan/issues/43)), which is not available at the verified revision; manifest-to-package paths unless the scan received a dependency graph with `--dependency-graph` ([#42](https://github.com/jarhu/crab-risk-scan/issues/42)); remediation deadlines, which the JSON report, SARIF, VEX and the finding drawer do not carry: only the server calculates them, and the WebUI shows them in the project overview's "Remediation deadlines" panel once a maintainer has set windows ([#41](https://github.com/jarhu/crab-risk-scan/issues/41)) |

No output on its own establishes that an absent finding was fixed. Only a `fixed` entry from a comparison against a trusted base, with comparable coverage, does.

## Triage on the server

The server keeps each project's scans, findings, exceptions and history. Maintainers triage; viewers read ([users and roles](../server.md#users-and-roles)). The [API reference](../api.md) lists the endpoints below.

### Record exceptions

- A maintainer records an exception in the WebUI finding drawer or with `PUT /projects/{key}/exceptions/{fingerprint}`, which needs a signed-in session, not an API token. The server sets `reviewer` to the signed-in user ([exceptions](../api.md#exceptions)).
- Give a justification only with `not_affected`. At the verified revision the API also accepts one for `accepted` and `false_positive`, but the exported file then makes `crab-risk-scan gate` exit 2 with `invalid_exceptions`.
- The API accepts an exception for a credential finding without a credential identity, but it never applies. Check `exception_eligible` on the finding item ([scans](../api.md#scans)); the WebUI shows "Exceptions do not apply" instead of the triage form ([finding history](../webui.md#finding-history)). The scan summary can still count such a finding as suppressed ([#104](https://github.com/jarhu/crab-risk-scan/issues/104)).
- All workers of a deployment share one `CRAB_CREDENTIAL_KEY` for every project, and CI runners that upload to the server need the same key ([workers](../server.md#workers), [step 8](#8-review-credential-exceptions)).
- `GET /projects/{key}/exceptions/export` downloads an exceptions v2 file for CI, as in step 7.

### Compare scans and read history

- `GET /scans/{id}/compare?base={id}` and the WebUI Compare page list new, fixed and unverified findings and count unchanged ones. Uploading this guide's r1 and r2 reports gives the same fixed and unverified findings as step 9. Select both scans on the same Scan history page ([#113](https://github.com/jarhu/crab-risk-scan/issues/113)).
- Both scans must belong to one project, and the server does not require a repository URL: two scans without one match, unlike the CLI. Give every scan a repository URL so that both comparisons agree.
- Finding history marks a finding `open`, `unverified` or `resolved` per stream; only a scan without errors and with comparable coverage resolves it ([finding history](../api.md#finding-history)). A changed credential key can resolve a credential that is still present ([#195](https://github.com/jarhu/crab-risk-scan/issues/195)).

### Scan-time gate and current triage

A scan's stored `policy` and status record the gate at scan time, and the server never re-gates them. Summary counts, findings, dashboards and report downloads (`GET /scans/{id}/report?format=docx&template=executive`, or the WebUI "DOCX technical" and "DOCX executive" buttons) use the current exceptions. To act on the current decisions in a pipeline, export the exceptions and run `crab-risk-scan gate` on the report ([triage and reports](../server.md#triage-and-reports)). The export holds only the exceptions recorded on the server, and `gate --exceptions` ignores those embedded in the report, so record any decision embedded in an uploaded report on the server too before you rely on the export. A scan run by a server worker never receives the project's exceptions or a policy file, so its stored `policy` ignores even the exceptions that existed at scan time.

## Qualify an exact build

To decide whether an exact CRAB build is fit to run, read the release evidence for that version, such as the [0.3.0 release decision](../release-0.3.0.md). It covers the tool's own tests and qualification, not the security of any target you scan.

## Troubleshooting and limits

| Symptom | Cause and action |
|---|---|
| Every base finding is `unverified` and every finding `new` | The scan has no repository URL, or the URL or target directory name differs from the base. Rescan with the same `--repository` and directory name. |
| A finding disappeared but is `unverified` | Its producer lacks comparable coverage: a saved report, an incomplete engine run, a version change or errors. See [step 9](#9-apply-the-fix-and-compare-scans). |
| An exception does not suppress | It expired, the flagged lines or path changed the fingerprint, or it targets a credential finding scanned without the key or with another key |
| A stale exception after a fix, or a report recommends "Remove stale exceptions" | Not proof of the fix. Check the comparison against a trusted base: delete the entry when its finding is `fixed`, keep it while the finding is `unverified`, and review a finding that reappears with a new fingerprint again. |
| The server counts a finding as suppressed, but it is open | A credential finding without an identity ([#104](https://github.com/jarhu/crab-risk-scan/issues/104)). Check `exception_eligible`. |
| The base report came from the branch under review | Do not use it: the code under review can hide its own findings. Take the base from a protected source ([trusted baselines](../ci.md#trusted-baselines)). |
| The technical and management reports look the same | One call with `--template executive` applied it to every Markdown, HTML and DOCX output. Use separate calls. |
| A report says coverage is complete although only saved reports were imported | Both summaries count `imported` as complete. Read the Origin column. |
| `gate` on a server export exits 2 with `invalid_exceptions` | An exported `accepted` or `false_positive` exception carries a justification. Save the exception again on the server without a justification, or change its status to `not_affected`, then export again. |
| Remediation deadlines and SLA | Server only and opt-in ([#41](https://github.com/jarhu/crab-risk-scan/issues/41)). A maintainer sets windows in days per severity under Project settings, or with `PUT /projects/{key}/remediation-policy` from a signed-in session. `GET /projects/{key}/remediation` and the "Remediation deadlines" panel on the project overview list open and unverified findings with their last-observed owners, age, due date and state, filterable by owner and state ([remediation deadlines](../api.md#remediation-deadlines)). An active exception shows an entry as `reviewed` instead of overdue but does not restart the clock, and an unverified absence does not stop it. Command-line reports carry no deadlines. |
| Reachability of a vulnerable dependency | Not available at the verified revision. [#43](https://github.com/jarhu/crab-risk-scan/issues/43) tracks Python advisories only; no open issue covers other ecosystems. |
| Dependency paths from each manifest | Supply a CycloneDX dependency graph for each manifest and revision ([#42](https://github.com/jarhu/crab-risk-scan/issues/42)). `scan` and `ci` with `--dependency-graph MANIFEST BOM.json` record the paths in the JSON report, the API and the WebUI finding detail; `crab-risk-scan remediation --inventory MANIFEST BOM.json` lists them in the worklist ([step 5](#5-prioritize)). CRAB cannot check that the BOM belongs to the manifest and derives no paths without one. Upgrade receiving servers before scanners pass the flag ([migration](../roadmap.md#dependency-path-report-compatibility-42)). |
| Report Analysis of existing findings | Optional and advisory ([Report Analysis](../analysis.md)): with the `analysis` extra, `crab-risk-scan analysis preview` writes the redacted payload for review, `analysis run` writes advisory verdicts to a separate analysis file, and `analysis show` lists the report's findings with those verdicts. None of them changes severities, exceptions or the policy result. `run` sends nothing unless `--consent` matches the payload digest that `analysis preview` printed for the same inputs. Only the offline `replay` provider ships. It returns recorded test responses and is not a model, so no data reaches a model provider at the verified revision. Credential findings and dependency (`sca`) findings are never submitted. Review a model-assessed false positive before you record an exception. |

[Reporting](../reporting.md) · [Integrations and policy](../integrations.md) · [Detection rules](../detection-rules.md) · [Coverage](../coverage.md) · [CI runner](../ci.md) · [Server reference](../server.md) · [API reference](../api.md) · [WebUI](../webui.md) · [Roadmap and migrations](../roadmap.md)
