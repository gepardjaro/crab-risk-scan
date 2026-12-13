# Scan your repository and fix findings in pull requests

This guide is for code owners: the maintainers who decide what merges into a repository and fix what CRAB finds in it. It starts with a first scan of the shipped [demo fixture](../../examples/demo) on your own computer, shows how to read and fix a finding and how to prove the fix with a comparable rescan, and then adds CRAB to GitHub Actions so that every pull request is checked. The references remain the source for detail: the [README](../../README.md) for the command line, the [CI runner reference](../ci.md) for every runner flag, template input and artifact, the [integrations reference](../integrations.md) for engines, databases, policies and exceptions, the [coverage reference](../coverage.md) for what a clean result covers, and the [rule catalog](../detection-rules.md) for every rule ID.

> **Verified revision.** This guide was checked on 9 December 2026 against commit [`d3ed51bc66802959d33eab144373c71d8460870c`](https://github.com/jarhu/crab-risk-scan/commit/d3ed51bc66802959d33eab144373c71d8460870c) (CRAB 0.3.2 plus unreleased changes).
>
> - **Ran:** the commands in steps 1 to 11, except the `git push` commands, from a fresh clone on Ubuntu 24.04 (`linux/amd64`) with bash 5.2, git 2.43.0, jq 1.7, an empty `HOME` and no global git configuration. They ran once with Python 3.13.18 and once with Python 3.11.18; the database download in step 6 ran in the Python 3.13 run only. Neither was Ubuntu 24.04's own Python 3.12: 3.13.18 was a build under `/usr/local` that includes the venv module, and 3.11.18 a package from outside the Ubuntu archive (`+noble1`) with `python3.11-venv` installed. Ubuntu's default `python3` and a system without the venv package were not tested. The engines were the pinned Opengrep 2.0.0, Bandit 1.9.4, Gitleaks 8.28.0, Checkov 3.2.495+crab.1, Trivy 0.76.2 and OSV-Scanner 2.7.1.
> - **Simulated:** the CI results in steps 8 and 9 come from local simulations, not from GitHub. The installed `crab-risk-scan ci .` ran in the practice repository with the action's scan arguments and the same engines, without network access, after the action's `db update` command run with the installed CLI on the host network. Of the GitHub Actions variables it had only `GITHUB_ACTIONS`, `GITHUB_SERVER_URL`, `GITHUB_REPOSITORY=OWNER/app`, `GITHUB_WORKSPACE`, `GITHUB_OUTPUT` and `GITHUB_STEP_SUMMARY`. The scan and enforce scripts of the [action](../../integrations/github-actions/action.yml) also ran unchanged, with a stub `docker` that ran the installed CLI and ignored the container options (`--network none`, the read-only mount, `--user` and `--cap-drop`). With the workflow's inputs, the stub's `db update` downloaded the Trivy database on the host network, and the scans of the practice repository ended with exit statuses 0 and 1. With the same inputs, and with Trivy removed from the engines, `db update` failed and the scan step stopped with an empty `exit-code`. With the action's default image, which the stub refused with an imitation of Docker's missing-image error, the `exit-code` was 125 with `update-db` off and empty with `update-db` on. The stub returns 125 itself, so these runs show how the scripts handle that status, not what Docker returns. Each of these runs ended with `CRAB scan incomplete` and exit status 2, without a `crab-run.json`. The scan's own exit status 2 occurred only in the `crab-risk-scan ci .` simulation. The workflow's `git fetch` and `git checkout` of this commit ran; its `docker build` did not.
> - **Earlier check, not repeated:** real Docker ran only in a check of this guide on the same day against the earlier commit `57b777ccfca9bd1b1bf4eeae83d80160315105c6`. There the action's scan and enforce scripts ran on a **stand-in** image (`python:3.13-slim` with CRAB from that commit and the pinned engines, but without git and PowerShell), with the read-only workspace mount, `--network none` and the dropped capabilities. They ran as root, the sandbox's own user, because the action starts the container under the runner's uid. A separate container with the action's arguments confirmed that the workspace was read-only, the network unreachable and no capabilities were left, and a separate manual scan ran under uid 1001 and passed. With `update-db: "true"` the first run passed only with an already filled cache: with an empty cache the database download inside the stand-in container failed, and the action stopped with exit 2. The action and [`scanner.Dockerfile`](../../deployments/docker/scanner.Dockerfile) are identical in both commits; the CRAB code in the image is not.
> - **Not exercised:** the `git push` commands; the real scanner image, and with it git, PowerShell and PSScriptAnalyzer in CI and a database download inside the action's container (`docker build` of `scanner.Dockerfile` was not attempted for this commit; at the earlier commit it stopped at its first `apt-get` when `deb.debian.org` could not be resolved); any run on GitHub, including `actions/checkout`, the cache, the SARIF upload and its permissions, code-scanning alerts, annotations, the job summary and the artifact upload; the CODEOWNERS and ruleset settings in step 10; private repositories and pull requests from forks.
>
> Other revisions can behave differently: read the [migration notes](../roadmap.md) of the revision you use.

## Before you start

| You need | For | Notes |
|---|---|---|
| Linux with bash, git, jq and Python 3.11 or newer with its venv module; macOS was not tested | Steps 1 to 11 | No CRAB extras are needed. On Debian and Ubuntu the venv module is a separate package: `sudo apt install python3-venv` for the distribution's own `python3`, or the matching `python3.X-venv` package for another version (for example `python3.13-venv`). Apart from pip's download cache in `~/.cache/pip`, which step 1 and the `engines install` commands fill (about 70 MB in the verification runs), the commands keep their files below the working directory you create in step 1. CRAB also uses temporary folders in the system temporary directory during a run and removes them afterwards. |
| Network access to GitHub and PyPI, including GitHub's release-asset hosts (`objects.githubusercontent.com`, `release-assets.githubusercontent.com`) and `files.pythonhosted.org` | Installing CRAB (step 1) and the engines (step 6) | A scan itself needs no network access. The [network policy](../network.md#enforcement) lists the origins of CRAB's engine downloads. |
| Network access to `osv-vulnerabilities.storage.googleapis.com` and to the registries Trivy downloads its databases from | The database download in step 6 | CRAB does not override Trivy's registries, and Trivy connects to them itself. For the pinned Trivy 0.76.2, `trivy image --help` names `mirror.gcr.io` by default, with `ghcr.io` as fallback. See [offline databases](../integrations.md#offline-databases). |
| About 4.5 GB of free disk space | Steps 1 and 6 | About 0.7 GB for the CRAB checkout and venv, pip's download cache and the six engines, which step 6 installs even without the databases, plus about 3.4 GB for the Trivy and OSV-Scanner databases in step 6. Peak use during the download was not measured. |
| A GitHub account that can create a repository, with Actions enabled, and git able to push to it | Steps 7 to 9 | Code scanning must be available for the repository. On private and internal repositories it needs GitHub Code Security. Step 10's CODEOWNERS and ruleset advice also applies on GitHub. |

Install CRAB in a directory that you trust and run the installed `crab-risk-scan` command from outside the repository you scan. Do not run `python -m crab_risk_scan` from inside a checkout: Python would then import modules from the scanned files. In CI the action in step 8 takes care of how CRAB runs: it starts the `crab-risk-scan` command installed in the scanner image and mounts your checkout read-only. What you still decide there is which CRAB the image contains: step 8 builds it from the commit you reviewed.

## Scan on your computer

### 1. Install CRAB

```bash
mkdir crab-guide && cd crab-guide
git clone -q https://github.com/jarhu/crab-risk-scan.git crab
git -C crab checkout -q --detach d3ed51bc66802959d33eab144373c71d8460870c
python3 -m venv venv
venv/bin/python -m pip install -q --disable-pip-version-check ./crab
venv/bin/crab-risk-scan engines
```

```text
opengrep          pinned 2.0.0     found -         not_installed     -
bandit            pinned 1.9.4     found -         not_installed     -
gitleaks          pinned 8.28.0    found -         not_installed     -
checkov           pinned 3.2.495+crab.1  found -         not_installed     -
shellcheck        pinned 0.11.0    found -         not_installed     -
psscriptanalyzer  pinned 1.24.0    found -         not_installed     -
trivy             pinned 0.76.2    found -         not_installed     -
osv-scanner       pinned 2.7.1     found -         not_installed     -
syft              pinned 1.32.0    found -         not_installed     -
```

This builds CRAB from a source revision you reviewed. It is separate from the releases on PyPI and in the container registry. Record the full commit hash: every commit since the `v0.3.2` release still reports the version `0.3.2`, so the version string does not identify the scanner's rules. `engines` lists the external engines. None is installed yet, and the first scans use only CRAB's built-in checks.

### 2. Make a practice repository from the shipped fixture

```bash
cp -R crab/examples/demo app
cat -n app/Dockerfile app/client.py
```

```text
     1	FROM scratch
     2	USER 0
     3	import ssl
     4	
     5	# Illustrative source for static analysis.
     6	context = ssl._create_unverified_context()
```

The folder name `app` matters. CRAB records it as the report's `target`, and a comparison with an earlier report counts only when the target and the repository URL are the same ([trusted baselines](../ci.md#trusted-baselines)). In GitHub Actions the scanned folder is the checkout, which is named after the repository, so step 7 names the GitHub repository `app` too.

### 3. Run your first scan

```bash
venv/bin/crab-risk-scan scan app --engines none --repository https://github.com/OWNER/app --output-dir results/first
echo $?
ls results/first
jq -r '.findings[] | [.rule, .severity, .kind, "\(.path):\(.line)", .fingerprint] | @tsv' results/first/report.json
```

```text
1
report.csv
report.html
report.json
report.md
report.sarif
CRAB-CTR-001	medium	review	Dockerfile:2	347555fe5bce8480b9959ba1034a7c216e35927b993b60334960a3c02d55e1bc
CRAB-PY-001	medium	review	client.py:4	1fa5a64d0eca8a0447b10388e384d006823f4c3cf7d7ac18972a325287c5e633
```

`--engines none` runs only the built-in checks, so nothing else has to be installed. `--repository` records where the code lives; use the URL your repository will have, with your account or organization in place of `OWNER`. The scan itself prints nothing; the results are in `results/first`.

| Finding | Location | What it means |
|---|---|---|
| `CRAB-CTR-001`, medium | `Dockerfile:2` | The final stage of the image runs as root (CWE-250) |
| `CRAB-PY-001`, medium | `client.py:4` | The code creates a TLS context that does not verify certificates (CWE-295) |

Both are of kind `review`: code that a person should examine. The default policy fails on every open finding, so the scan exits 1. The [walkthrough in the README](../../README.md#from-scan-to-report) shows the complete JSON finding and policy record for this scan, and [reports](../../README.md#reports) lists the formats in `results/first`.

| Exit status | `scan`, `ci` and `gate` | The GitHub Actions job in step 8 |
|---|---|---|
| 0 | The policy passed. With `ci --no-fail`, also when it failed. | The CRAB step passes |
| 1 | The policy failed | The CRAB step fails with exit status 1 |
| 2 | The scan is incomplete: an engine failed or is missing under `--engines all`, a required database is missing, a report or output path was refused, or an option, environment variable or configuration file was invalid. For `ci` also when the artifacts could not be written, or a required upload failed. Status 2 takes precedence over 1, and `--no-fail` never hides it. | The CRAB step fails with exit status 2. It also reports every other non-zero status of the scanner container as incomplete. |

See [exit status](../ci.md#exit-status) for the runner and [commands](../../README.md#commands) for every command.

### 4. Locate the code and read the evidence

```bash
sed -n 4p app/client.py
jq -c '.findings[] | select(.rule == "CRAB-PY-001") | {producer, rule_pack, category, kind, cwe, message, path, line, byte_offset, end_byte_offset}' results/first/report.json
jq -c '.runs[0].results[] | {ruleId, uri: .locations[0].physicalLocation.artifactLocation.uri, line: .locations[0].physicalLocation.region.startLine, fingerprint: .partialFingerprints["crab/v2"]}' results/first/report.sarif
cut -d, -f1,5,7,8,20 results/first/report.csv
```

```text
context = ssl._create_unverified_context()
{"producer":"crab","rule_pack":"pinch-v1","category":"sast","kind":"review","cwe":["CWE-295"],"message":"Review use of an unverified TLS context. Prefer ssl.create_default_context().","path":"client.py","line":4,"byte_offset":10,"end_byte_offset":42}
{"ruleId":"crab/CRAB-CTR-001","uri":"Dockerfile","line":2,"fingerprint":"347555fe5bce8480b9959ba1034a7c216e35927b993b60334960a3c02d55e1bc"}
{"ruleId":"crab/CRAB-PY-001","uri":"client.py","line":4,"fingerprint":"1fa5a64d0eca8a0447b10388e384d006823f4c3cf7d7ac18972a325287c5e633"}
severity,rule,path,line,fingerprint
medium,CRAB-CTR-001,Dockerfile,2,347555fe5bce8480b9959ba1034a7c216e35927b993b60334960a3c02d55e1bc
medium,CRAB-PY-001,client.py,4,1fa5a64d0eca8a0447b10388e384d006823f4c3cf7d7ac18972a325287c5e633
```

| Field | How to read it |
|---|---|
| `path`, `line` | Relative to the scanned folder, here `app`. SARIF (Static Analysis Results Interchange Format, the report format GitHub code scanning reads) uses the same base in `artifactLocation.uri`, and the CSV and Markdown reports show the same location. |
| `byte_offset`, `end_byte_offset` | The span of the flagged code in UTF-8 bytes, counted from the start of the reported line (`end_byte_offset` from the start of `end_line` when the code spans lines). Here bytes 10 to 42 of line 4 are `ssl._create_unverified_context()`. |
| `producer`, `rule_pack`, `rule` | Who reported it, and with which rules. `rule_pack` names the rule set behind the finding: `crab` with `pinch-v1` is a built-in check; engine findings name the engine, such as `bandit`, and its rule pack. For Trivy the rule pack includes the advisory database date when available (step 6). Look the rule up in the [rule catalog](../detection-rules.md#crab-native-source-checks), which also says what the rule cannot establish: `CRAB-PY-001` matches the call by name and does not prove that the context is used for a connection. |
| `kind` | `review` asks a person to look at the code; `vulnerability` comes from advisories and engine rules |
| `category`, `cwe` | The area (`sast`, `secrets`, `iac`, `sca`, `container`) and the weakness as a CWE (Common Weakness Enumeration) ID |
| `fingerprint` | The finding's identity across scans. It survives unrelated line changes. SARIF carries it as `partialFingerprints["crab/v2"]`; exceptions and comparisons use it. |

Two more report sections help with larger repositories. `groups` joins findings that describe the same code, for example a built-in finding and an engine finding on one call (step 6 shows one). `--codeowners auto` adds the owners of each finding from your CODEOWNERS file ([ownership](../reporting.md#ownership)).

Locations depend on what was scanned. A local scan of `app` reports `client.py`. A CI annotation uses the path from the checkout root, and code scanning reads SARIF paths from the repository root. Scan the repository root in CI, as step 8 does, so that the alerts point at the right files ([GitHub Actions](../ci.md#github-actions)).

### 5. Fix the finding and confirm it with a comparable rescan

Replace the unverified context with the default one, which checks certificates and host names, and scan again with the first report as the baseline:

```bash
cat > app/client.py <<'EOF'
import ssl

# Illustrative source for static analysis.
context = ssl.create_default_context()
EOF
venv/bin/crab-risk-scan scan app --engines none --repository https://github.com/OWNER/app --new-since results/first/report.json --output-dir results/fixed
echo $?
jq -c '.comparison | {new, unchanged, fixed: [.fixed[].rule], unverified: [.unverified[].rule]}' results/fixed/report.json
```

```text
1
{"new":0,"unchanged":1,"fixed":["CRAB-PY-001"],"unverified":[]}
```

`CRAB-PY-001` is listed as `fixed`: the finding is gone, and CRAB has the evidence to say so. The scan still exits 1 because `CRAB-CTR-001` is `unchanged`.

A rescan is **comparable** when both scans agree on the following points. CRAB compares these itself. When one of them differs, CRAB cannot confirm a fix: a missing finding is listed as `unverified` instead of `fixed`.

- the `--repository` URL and the folder name;
- the CRAB version string recorded in the report. It gains `+osvfix.1` when OSV results were imported, so running OSV in only one of the two scans makes the built-in findings `unverified` too;
- for each engine, the same engine having run and completed, with the same version and the same rule pack. For Trivy the rule pack includes the database date, to the day. When the baseline records a target count, the rescan must cover at least as many targets.
- no scan error from that engine, and for the built-in checks, no parser that was missing or only partly used.

Keep these equal yourself, because CRAB cannot detect a difference:

- the CRAB commit or scanner image digest. Different commits can report the same version and rule pack.
- the OSV database contents. The rule pack identifies the scan mode and coverage revision.
- a Trivy database updated on the same day.

A rescan with a different CRAB commit or OSV database can still list a finding as `fixed` that was not corrected.

A missing or different repository URL, or a different folder name, has a wider effect: no finding counts as unchanged, so the remaining findings count as new and every finding of the baseline is unverified. Leave out `--repository` to see it:

```bash
venv/bin/crab-risk-scan scan app --engines none --new-since results/first/report.json --output-dir results/no-repository
jq -c '.comparison | {new, unchanged, fixed: [.fixed[].rule], unverified: [.unverified[].rule]}' results/no-repository/report.json
```

```text
{"new":1,"unchanged":0,"fixed":[],"unverified":["CRAB-CTR-001","CRAB-PY-001"]}
```

[Trusted baselines](../ci.md#trusted-baselines) has the full rule.

Now fix the Dockerfile. The image is built `FROM scratch` and has no shell or tools for a health check to call, so the Dockerfile states that explicitly and runs as an unprivileged user:

```bash
printf 'FROM scratch\nHEALTHCHECK NONE\nUSER 10001\n' > app/Dockerfile
venv/bin/crab-risk-scan scan app --engines none --repository https://github.com/OWNER/app --new-since results/first/report.json --output-dir results/clean
echo $?
jq -c '.comparison | {new, unchanged, fixed: [.fixed[].rule], unverified: [.unverified[].rule]}' results/clean/report.json
```

```text
0
{"new":0,"unchanged":0,"fixed":["CRAB-CTR-001","CRAB-PY-001"],"unverified":[]}
```

`USER 10001` corrects `CRAB-CTR-001`. `HEALTHCHECK NONE` answers Checkov's health-check rule, which runs in step 6: it is a decision you make for an image that has nothing to probe, not a way to silence the rule. When a rule does not fit your case and the code cannot change, [ask for an exception](#11-decide-between-fixing-and-asking-security-for-an-exception) instead. This clean tree is what you push in step 7.

### 6. Check coverage before you trust a pass

A pass means only that the checks that ran found nothing. Scan the clean tree with the default engine selection, `auto`, and then with `all`:

```bash
venv/bin/crab-risk-scan scan app --repository https://github.com/OWNER/app --output-dir results/auto
echo $?
jq -r '.imports[] | [.producer, .status, (.reason // "")] | @tsv' results/auto/report.json
grep -m1 -o 'Coverage is [a-z]*[^.]*' results/auto/report.md
venv/bin/crab-risk-scan scan app --engines all --repository https://github.com/OWNER/app --output-dir results/all
echo $?
```

```text
0
opengrep	skipped	not_installed
bandit	skipped	not_installed
gitleaks	skipped	not_installed
checkov	skipped	not_installed
shellcheck	skipped	not_applicable
psscriptanalyzer	skipped	not_applicable
trivy	skipped	not_applicable
trivy-image	skipped	not_applicable
osv	skipped	not_applicable
Coverage is incomplete, so the rating is a lower bound
crab-risk-scan scan: incomplete: 4 errors
  input 1 (opengrep): producer_failed
  input 2 (bandit): producer_failed
  input 3 (gitleaks): producer_failed
  input 4 (checkov): producer_failed
2
```

`auto` skips engines that are not installed and still exits 0, but the report says that coverage is incomplete. `all` turns every missing engine that applies into an error and exits 2. To investigate any scan, read `imports[].status` and `reason`, `errors`, `container_coverage` and `parser_coverage` in `report.json`, or the coverage table in `report.md`. [Engine selection](../integrations.md#engine-selection) and [reason identifiers](../integrations.md#reason-identifiers) explain each status and reason, and [investigating partial coverage offline](../integrations.md#investigating-partial-coverage-offline) covers an engine that stopped early.

Install the four engines that apply to this repository. `CRAB_ENGINE_DIR` must be an absolute path to the `bin` folder; CRAB ignores a relative value and then treats the engines as not installed.

```bash
venv/bin/crab-risk-scan engines install --dest engines --engine opengrep --engine bandit --engine gitleaks --engine checkov
export CRAB_ENGINE_DIR="$PWD/engines/bin"
venv/bin/crab-risk-scan engines
```

```text
opengrep: installed 2.0.0 -> …/crab-guide/engines/bin/opengrep
bandit: installed 1.9.4 -> …/crab-guide/engines/bin/bandit
gitleaks: installed 8.28.0 -> …/crab-guide/engines/bin/gitleaks
checkov: installed 3.2.495+crab.1 -> …/crab-guide/engines/bin/checkov
opengrep          pinned 2.0.0     found 2.0.0     ok                …/crab-guide/engines/bin/opengrep
bandit            pinned 1.9.4     found 1.9.4     ok                …/crab-guide/engines/bin/bandit
gitleaks          pinned 8.28.0    found 8.28.0    ok                …/crab-guide/engines/bin/gitleaks
checkov           pinned 3.2.495+crab.1  found 3.2.495+crab.1  ok                …/crab-guide/engines/bin/checkov
shellcheck        pinned 0.11.0    found -         not_installed     -
psscriptanalyzer  pinned 1.24.0    found -         not_installed     -
trivy             pinned 0.76.2    found -         not_installed     -
osv-scanner       pinned 2.7.1     found -         not_installed     -
syft              pinned 1.32.0    found -         not_installed     -
```

Paths in this guide's output are shortened to `…/crab-guide`. Later scans that use these engines need `CRAB_ENGINE_DIR` in the current shell; in a new terminal, set it again. `engines install` checks every download by SHA-256. Release assets (binaries, archives and the PSScriptAnalyzer package) are checked against the digests in the [engine lock](../../crab_risk_scan/engines.lock.json). The pip engines, Bandit and Checkov, install only wheels listed in their hash-locked requirement files in [`crab_risk_scan/engines/`](../../crab_risk_scan/engines), with `pip --require-hashes` ([installing engines](../integrations.md#installing-engines)).

Scan the original fixture with the engines, under the same folder name, then rescan your fixed tree against it:

```bash
mkdir original && cp -R crab/examples/demo original/app
venv/bin/crab-risk-scan scan original/app --repository https://github.com/OWNER/app --output-dir results/engines-first
echo $?
jq -r '.findings[] | [.producer, .rule, .severity, .kind, "\(.path):\(.line)"] | @tsv' results/engines-first/report.json
jq -c '.groups[] | {severity, observations: (.observations | length)}' results/engines-first/report.json
venv/bin/crab-risk-scan scan app --repository https://github.com/OWNER/app --new-since results/engines-first/report.json --output-dir results/engines-fixed
echo $?
jq -c '.comparison | {new, unchanged, fixed: [.fixed[].rule], unverified: [.unverified[].rule]}' results/engines-fixed/report.json
jq -c '.imports[] | select(.frameworks) | .frameworks[]' results/engines-fixed/report.json
```

```text
1
crab	CRAB-CTR-001	medium	review	Dockerfile:2
bandit	B323	medium	vulnerability	client.py:4
crab	CRAB-PY-001	medium	review	client.py:4
checkov	CKV_DOCKER_2	unknown	vulnerability	Dockerfile:1
{"severity":"medium","observations":1}
{"severity":"medium","observations":2}
{"severity":"unknown","observations":1}
0
{"new":0,"unchanged":0,"fixed":["CRAB-CTR-001","B323","CRAB-PY-001","CKV_DOCKER_2"],"unverified":[]}
{"framework":"dockerfile","findings":0,"status":"complete"}
```

The engines add Bandit's `B323` on the same call as `CRAB-PY-001`, which the report groups into one issue (two observations), and Checkov's `CKV_DOCKER_2`, the missing health check. After the fixes all four are `fixed`, because both scans ran the same engines and each engine completed. Checkov evaluated only the `dockerfile` framework here and reports it per framework: a framework that is `skipped` is not a clean result ([Checkov framework coverage](../coverage.md#checkov-framework-coverage)).

A rescan with fewer engines cannot confirm what those engines found:

```bash
venv/bin/crab-risk-scan scan app --engines none --repository https://github.com/OWNER/app --new-since results/engines-first/report.json --output-dir results/engines-none
jq -c '.comparison | {new, unchanged, fixed: [.fixed[].rule], unverified: [.unverified[].rule]}' results/engines-none/report.json
```

```text
{"new":0,"unchanged":0,"fixed":["CRAB-CTR-001","CRAB-PY-001"],"unverified":["B323","CKV_DOCKER_2"]}
```

#### Dependency manifests need offline databases

Trivy and OSV-Scanner check dependency manifests and lockfiles against advisory databases that CRAB reads offline. When either engine is installed and a manifest is present, a missing database makes the scan incomplete, also under `auto`. The CI scanner image contains both engines. To see this, install them and scan a copy of the practice repository with a synthetic `requirements.txt`:

```bash
venv/bin/crab-risk-scan engines install --dest engines --engine trivy --engine osv-scanner
mkdir deps && cp -R app deps/app && printf 'requests==2.31.0\n' > deps/app/requirements.txt
venv/bin/crab-risk-scan scan deps/app --cache-dir crab-cache --output-dir results/deps-no-db
echo $?
jq -r '.imports[] | select(.status == "failed") | [.producer, .status, .reason] | @tsv' results/deps-no-db/report.json
```

```text
trivy: installed 0.76.2 -> …/crab-guide/engines/bin/trivy
osv-scanner: installed 2.7.1 -> …/crab-guide/engines/bin/osv-scanner
crab-risk-scan scan: incomplete: 2 errors
  input 7 (trivy): producer_failed
  input 9 (osv): producer_failed
2
trivy	failed	database_missing
osv	failed	database_missing
```

Download the databases into the same cache, which needs network access, and scan again. `db update` prints nothing until both databases are in place, which can take a while on a slow connection; in the run behind this guide, the update and the scan after it finished in under a minute and a half:

```bash
venv/bin/crab-risk-scan db update --cache-dir crab-cache deps/app
venv/bin/crab-risk-scan scan deps/app --cache-dir crab-cache --output-dir results/deps
echo $?
jq -r '.imports[] | select(.producer == "trivy" or .producer == "osv") | [.producer, .status, .rule_pack] | @tsv' results/deps/report.json
```

```text
trivy: updated …/crab-guide/crab-cache/trivy
osv: updated 1/1 ecosystems (PyPI)
1
trivy	complete	trivy-db@2026-12-09
osv	complete	osv-offline
```

The example above shows the output at the revision tested for this guide. Current filesystem scans use [updated rule packs](../integrations.md#engines) such as `trivy-db-v2@2026-12-09` and `osv-offline-v2`.

The scan completes and exits 1, because the advisory databases list vulnerabilities for this version of `requests`; the number changes as the advisories change, and the Trivy rule pack records the database date. The cache held 3.4 GB afterwards. Keep it outside the repository: CRAB refuses a cache inside the scanned folder. Pass the same `--cache-dir` to every scan, and refresh it with `db update` as often as your policy requires. See [offline databases in CI](../ci.md#offline-databases-in-ci) and [offline databases](../integrations.md#offline-databases).

## Scan every pull request

### 7. Put the practice repository on GitHub

Add a policy file and an empty exceptions file, and commit the clean tree from step 5:

```bash
mkdir app/.crab
printf '{"version": 1}\n' > app/.crab/policy.json
printf '{"version": 2, "exceptions": []}\n' > app/.crab/exceptions.json
git -C app init -q -b main
git -C app config user.name "Example Owner"
git -C app config user.email owner@example.com
git -C app add .
git -C app commit -q -m "Add the practice repository"
git -C app log --oneline --name-only
```

```text
a86bca9 Add the practice repository
.crab/exceptions.json
.crab/policy.json
Dockerfile
client.py
```

Your commit hash differs: it depends on the author, the email address and the time of the commit. Use your own name and email address, and leave out the two `git config` lines if your git identity is already set; without an identity, `git commit` stops with `Author identity unknown` and exit status 128. The policy `{"version": 1}` keeps the default: every open finding fails. The [policy schema](../../crab_risk_scan/schemas/policy-v1.schema.json) lists the other settings.

Create an empty repository named `app` on GitHub under `OWNER`, then push, with your account or organization in place of `OWNER` in the remote URL. `git push` needs a way to authenticate to GitHub, for example an SSH remote with your key, or HTTPS after an interactive `gh auth login` that answers yes to "Authenticate Git with your GitHub credentials?":

```bash
git -C app remote add origin https://github.com/OWNER/app.git
git -C app push -u origin main
```

### 8. Add CRAB to GitHub Actions

Add one workflow file. It builds the scanner image from the CRAB commit you installed in step 1, restores the database cache and runs the [GitHub Action](../../integrations/github-actions/action.yml) from the same commit:

```bash
mkdir -p app/.github/workflows
cat > app/.github/workflows/crab.yml <<'EOF'
name: CRAB
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
  security-events: write
  # only required for workflows in private repositories
  actions: read
jobs:
  crab:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - name: Build the CRAB scanner image from a reviewed commit
        env:
          CRAB_SHA: d3ed51bc66802959d33eab144373c71d8460870c
        run: |
          src="$RUNNER_TEMP/crab-src"
          git init -q "$src"
          git -C "$src" fetch -q --depth 1 https://github.com/jarhu/crab-risk-scan.git "$CRAB_SHA"
          git -C "$src" checkout -q --detach FETCH_HEAD
          docker build -f "$src/deployments/docker/scanner.Dockerfile" --build-arg INSTALL_PWSH=true \
            -t crab-risk-scan:local "$src"
      - uses: actions/cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0
        with:
          path: ${{ runner.temp }}/crab-cache
          key: crab-db-${{ github.run_id }}
          restore-keys: crab-db-
      - uses: jarhu/crab-risk-scan/integrations/github-actions@d3ed51bc66802959d33eab144373c71d8460870c
        with:
          image: crab-risk-scan
          image-tag: local
          policy: .crab/policy.json
          exceptions: .crab/exceptions.json
          cache-dir: crab-cache
          update-db: "true"
EOF
git -C app add .github/workflows/crab.yml
git -C app commit -q -m "Scan with CRAB"
```

```bash
git -C app push
```

This push adds a workflow file, which needs more than the permission to push code when you push over HTTPS. If it is rejected although the push in step 7 worked, see [Troubleshooting](#troubleshooting).

| Step | What it does |
|---|---|
| `actions/checkout` | Checks out your repository into the workspace. `persist-credentials: false` keeps the job's token out of `.git/config`, where the scanned files and the engines could read it. |
| Build the scanner image | Fetches the reviewed CRAB commit into `$RUNNER_TEMP`, outside the workspace, and builds [`scanner.Dockerfile`](../../deployments/docker/scanner.Dockerfile) as `crab-risk-scan:local`. Do not use `actions/checkout` for this: its `path` lies inside the workspace, and the scan of `.` would then include CRAB's own source. `INSTALL_PWSH=true` adds PowerShell, as in the published image, so PSScriptAnalyzer can run ([scanner image](../ci.md#scanner-image)). |
| `actions/cache` | Restores the newest database cache into `$RUNNER_TEMP/crab-cache`. It saves a new entry only when the whole job succeeds: the pinned action's [`action.yml`](https://github.com/actions/cache/blob/55cc8345863c7cc4c66a329aec7e433d2d1c52a9/action.yml) runs its save step under `post-if: success()`. Runs that fail save nothing, including a policy failure (exit 1), an incomplete scan (exit 2), a failed image build and a failed `db update`. Later runs restore the last entry saved by a passing run; until a run passes, every run starts with an empty cache, and if your `main` branch still has open findings, its job fails and never saves one. Because the key contains the run ID, each successful run saves a new entry, and an entry can hold several gigabytes (the database cache was 3.4 GB in the simulation); check the cache usage and limit of your repository. This comes from the action's definition; the cache was not exercised for this guide. |
| CRAB action | Runs the scan in the image you built; see the inputs below. |

The CRAB action's inputs:

- `image` and `image-tag` select the image you built.
- `path` defaults to `.`, the repository root.
- `policy` and `exceptions` are relative to the workspace, not to `path`.
- `engines` defaults to `auto`, and the image contains every engine.
- `cache-dir: crab-cache` resolves against `$RUNNER_TEMP`, so it is the cached folder. An empty `cache-dir` resolves to the same folder.
- `update-db` runs `db update` with network access before the scan, while the scan itself runs with `--network none`. If the update fails, the CRAB step stops before the scan, with no SARIF upload, no artifact and no outputs.

To keep the databases also from runs on `main` that fail the policy, replace `actions/cache` with `actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9` before the CRAB step (with the same `path`, `key` and `restore-keys`) and `actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9` after it (with the same `path` and `key`). Give the CRAB step `id: crab` and the save step `if: ${{ !cancelled() && github.event_name == 'push' && (steps.crab.outputs.exit-code == '0' || steps.crab.outputs.exit-code == '1') }}`. The condition skips a failed `db update` and an incomplete scan, and saves only from `push` runs, because a cache saved by a `pull_request` run is scoped to the pull request's merge ref and `main` cannot restore it ([dependency caching](https://github.com/github/docs/blob/main/content/actions/reference/workflows-and-actions/dependency-caching.md)). This variant was not run for this guide.

The permissions let `actions/checkout` read the repository and the action upload SARIF to code scanning. `actions: read` matters only in private repositories: [GitHub's SARIF upload documentation](https://github.com/github/docs/blob/main/content/code-security/how-tos/find-and-fix-code-vulnerabilities/integrate-with-existing-tools/upload-sarif-file.md) adds it to its example workflows with the comment kept above, and the `upload-sarif` action that CRAB's action pins reads the workflow run through the Actions API during the upload. Neither the upload nor a private repository was tested for this guide.

Keep everything pinned: `CRAB_SHA` and the `uses:` line must name the same CRAB commit, so the image accepts the commands the action runs, and `actions/checkout` and `actions/cache` are pinned by commit hash. Without `image` and `image-tag`, the action pulls `ghcr.io/jarhu/crab-risk-scan:0.3.2` (see [below](#use-a-published-image-instead)). Every input is listed in [GitHub Actions](../ci.md#github-actions).

**Expected first run.** The push to `main` starts the workflow. A local simulation of this job, `crab-risk-scan ci .` with the GitHub Actions environment variables on the same tree and the same engines, printed this (without the `Artifacts:` line):

```text
CRAB 0.3.2 scan of app
Policy: passed (0 actionable, 0 suppressed)
Unsuppressed findings: critical 0, high 0, medium 0, low 0, info 0, unknown 0
Coverage: 3 of 9 inputs complete; shellcheck skipped (not_applicable), psscriptanalyzer skipped (not_applicable), trivy skipped (not_applicable), trivy-image skipped (not_applicable), osv skipped (not_applicable)
Native dockerfile: complete; 1 targets, 0 findings
Native compose: skipped; 0 targets, 0 findings (not_applicable)
Native image-config: skipped; 0 targets, 0 findings (no_image_archive)
Native sql: skipped; 0 targets, 0 findings (not_applicable)
Native mojo: skipped; 0 targets, 0 findings (not_applicable)
Native jinja: skipped; 0 targets, 0 findings (not_applicable)
Framework (input 4): checkov/arm skipped (not_reported)
Framework (input 4): checkov/cloudformation skipped (not_reported)
Framework (input 4): checkov/dockerfile complete; findings: 0
Framework (input 4): checkov/github_actions complete; findings: 0
Framework (input 4): checkov/kubernetes skipped (not_reported)
Exit status: 0
```

On GitHub the action also passes `GITHUB_SHA`, `GITHUB_REF*` and `GITHUB_HEAD_REF`, which the simulation did not set. The first line then also names the commit and the branch, for example `CRAB 0.3.2 scan of app at <commit> (main)`, and `report.json` and the SARIF also record them.

The job is expected to pass, with no findings. Coverage still reads incomplete, and this is expected for this layout: the `.crab/*.json` files and the workflow's YAML make Checkov select its `arm`, `cloudformation` and `kubernetes` frameworks, and Checkov returns nothing for them (`not_reported`). `github_actions` and `dockerfile` completed with no findings. Checkov therefore does not count as complete in the `Coverage:` line, although its status is `complete`; the `Framework` lines say why. Read every `skipped`, `partial` or `failed` row in the same way: decide whether files of that type are really absent, and investigate any row you cannot explain.

| Where | What you find |
|---|---|
| Job summary | `report.md`: the policy result, severity counts, the coverage table and the findings |
| Annotations | One per open finding (up to 50), with workspace-relative paths: an error for critical and high, a warning for medium and a notice for the other severities |
| Security, Code scanning | Alerts from `report.sarif` under the category `crab-risk-scan` |
| Artifact `crab-results` | The whole results folder, including `report.json` and the run record `crab-run.json` |
| Action outputs | Only `exit-code`, `passed`, `actionable`, `results-dir`, `json`, `sarif`, `markdown` and `scan-url`. Give the step an `id` to use them in later steps. Finding and severity counts are not outputs: read them in the job summary, or in `report.json` and `crab-run.json`. |

`update-db` downloads the Trivy database whenever the cache is empty or Trivy considers it out of date, even in a repository without dependency manifests. A restored cache exists only after an earlier successful job, or after a separate save step as described above. With a manifest such as `requirements.txt` and no database, the scan exits 2 with `trivy failed (database_missing)` and `osv failed (database_missing)` in the `Coverage:` line, so keep `update-db: "true"`. A restored cache that Trivy still considers current skips the Trivy download, but the OSV databases are downloaded again on every update for each package ecosystem (such as PyPI) found, so a repository with manifests needs network access for `update-db` on every run.

How the job ends:

- When the image build step fails, the job stops at that step and the CRAB action does not run.
- Otherwise the action's last step runs even after a failed scan step. It passes when the scanner exits 0, fails with exit status 1 when the scanner exits 1, and fails with exit status 2 on any other status, as in the [table in step 3](#3-run-your-first-scan).
- The `exit-code` output is not always 0, 1 or 2. It is `125` when Docker cannot find or pull the image and `update-db` is off, and empty when the scan step stopped early, for example after a failed `db update`. Both end with `CRAB scan incomplete` and exit status 2. In these cases no `crab-run.json` was written, although the message names it; read the job log.

#### Use a published image instead

Building takes time and needs network access to Docker Hub, Debian, PyPI and GitHub. When a release image is published, use it instead: remove the build step, verify the image as described in [verifying a release](../ci.md#verifying-a-release), and pass its digest, for example `image-tag: 0.3.2@sha256:DIGEST`, with the default `image`. On 9 December 2026 `ghcr.io/jarhu/crab-risk-scan:0.3.2`, the action's default, could not be pulled (`not found`); check before you switch.

### 9. Review a finding in a pull request

Create a branch that adds a file with the same weakness:

```bash
git -C app switch -q -c add-legacy-client
cat > app/legacy.py <<'EOF'
import ssl

LEGACY = ssl._create_unverified_context()
EOF
git -C app add legacy.py
git -C app commit -q -m "Add a legacy client"
```

```bash
git -C app push -u origin add-legacy-client
```

Open a pull request from `add-legacy-client` to `main`. In the local simulation of the job for this branch, the scanner printed these lines and exited 1 (the Coverage, Native and Framework lines, the same as for `main`, and the `Artifacts:` line are omitted):

```text
::warning file=legacy.py,line=3,endLine=3,title=CRAB medium%3A bandit/B323::Review bandit rule B323 at the reported location. Fingerprint 5a05ac061892dd4eb5830a74f6df7d77c974179efa8e70201c86ebf9794f6866.
::warning file=legacy.py,line=3,endLine=3,title=CRAB medium%3A crab/CRAB-PY-001::Review use of an unverified TLS context. Prefer ssl.create_default_context(). Fingerprint c685b652e47031aaa261ca1ed6dfa6715c5b8ed9b8768101d3d5f64fe85d76d5.
CRAB 0.3.2 scan of app
Policy: failed (2 actionable, 0 suppressed); violations: severity 2
Unsuppressed findings: critical 0, high 0, medium 2, low 0, info 0, unknown 0
Exit status: 1
```

On GitHub the first line also names the commit that GitHub checked out and the branch `add-legacy-client`. The CRAB step is then expected to fail, with the two medium findings shown as warning annotations on `legacy.py` line 3 and as code-scanning alerts. Open an annotation or alert, then read the evidence as in [step 4](#4-locate-the-code-and-read-the-evidence). To work with the full record, download the `crab-results` artifact, or reproduce the scan on your computer with the same repository URL, folder name, engines and CRAB commit. Run these commands and the fix rescan below from the `crab-guide` folder. The first line sets `CRAB_ENGINE_DIR` again as in step 6, in case you use a new terminal since then. Without it, `auto` skips the engines: the scan still exits 1, but `legacy.py` then shows only `CRAB-PY-001`, and `B323` is missing from the comparison.

```bash
export CRAB_ENGINE_DIR="$PWD/engines/bin"
venv/bin/crab-risk-scan scan app --repository https://github.com/OWNER/app --policy app/.crab/policy.json --exceptions app/.crab/exceptions.json --output-dir results/pr
echo $?
jq -r '.findings[] | [.producer, .rule, "\(.path):\(.line)", .fingerprint] | @tsv' results/pr/report.json
```

```text
1
bandit	B323	legacy.py:3	5a05ac061892dd4eb5830a74f6df7d77c974179efa8e70201c86ebf9794f6866
crab	CRAB-PY-001	legacy.py:3	c685b652e47031aaa261ca1ed6dfa6715c5b8ed9b8768101d3d5f64fe85d76d5
```

The image in CI also contains ShellCheck, PSScriptAnalyzer and Syft. ShellCheck and PSScriptAnalyzer find no shell or PowerShell files here, Trivy and OSV-Scanner, which you installed in step 6, find no dependency manifest, and Syft runs only when the workflow sets `sbom: true`, which this one does not. So the local result matches the CI result. For your own repositories, install the engines that apply, or run the scanner image locally ([scanner image](../ci.md#scanner-image)).

Fix the file, confirm the fix against the pull request's report, and push:

```bash
cat > app/legacy.py <<'EOF'
import ssl

LEGACY = ssl.create_default_context()
EOF
venv/bin/crab-risk-scan scan app --repository https://github.com/OWNER/app --policy app/.crab/policy.json --exceptions app/.crab/exceptions.json --new-since results/pr/report.json --output-dir results/pr-fixed
echo $?
jq -c '.comparison | {new, unchanged, fixed: [.fixed[].rule], unverified: [.unverified[].rule]}' results/pr-fixed/report.json
git -C app commit -q -am "Verify certificates in the legacy client"
```

```text
0
{"new":0,"unchanged":0,"fixed":["B323","CRAB-PY-001"],"unverified":[]}
```

```bash
git -C app push
```

The local simulation of the fixed branch exited 0, so the next run is expected to pass. Code scanning is expected to mark the alerts as fixed once an analysis of the same category no longer reports them; this was not observed for this guide.

### 10. Gate only new findings with a trusted baseline

A real repository usually has findings on the first day. A policy with `"new_only": true` fails only on findings that are not in a baseline report, so you can enforce CRAB on new code while you work through the backlog. Try it on a copy of the original fixture that stands for a `main` branch with two open findings:

```bash
printf '{"version": 1, "new_only": true}\n' > new-only.json
mkdir backlog && cp -R crab/examples/demo backlog/app
venv/bin/crab-risk-scan scan backlog/app --engines none --repository https://github.com/OWNER/app --output-dir results/backlog-main
printf 'import ssl\n\nLEGACY = ssl._create_unverified_context()\n' > backlog/app/legacy.py
venv/bin/crab-risk-scan scan backlog/app --engines none --repository https://github.com/OWNER/app --policy new-only.json --new-since results/backlog-main/report.json --output-dir results/backlog-pr
echo $?
jq -c '{comparison: (.comparison | {new, unchanged}), actionable: .policy.actionable}' results/backlog-pr/report.json
rm backlog/app/legacy.py
venv/bin/crab-risk-scan scan backlog/app --engines none --repository https://github.com/OWNER/app --policy new-only.json --new-since results/backlog-main/report.json --output-dir results/backlog-same
echo $?
jq -c '{comparison: (.comparison | {new, unchanged}), actionable: .policy.actionable}' results/backlog-same/report.json
```

```text
1
{"comparison":{"new":1,"unchanged":2},"actionable":1}
0
{"comparison":{"new":0,"unchanged":2},"actionable":0}
```

The pull request with a new finding fails, and the unchanged backlog passes while its findings stay in the report. Two mistakes make every finding count again:

```bash
venv/bin/crab-risk-scan scan backlog/app --engines none --policy new-only.json --new-since results/backlog-main/report.json --output-dir results/backlog-no-repository
echo $?
jq -c '{new: .comparison.new, actionable: .policy.actionable}' results/backlog-no-repository/report.json
venv/bin/crab-risk-scan scan backlog/app --engines none --repository https://github.com/OWNER/app --policy new-only.json --output-dir results/backlog-no-baseline
echo $?
jq -c '{new: .comparison.new, actionable: .policy.actionable}' results/backlog-no-baseline/report.json
```

```text
1
{"new":2,"actionable":2}
1
{"new":null,"actionable":2}
```

Without the same repository URL every finding is new; without `--new-since` the gate counts every finding.

The baseline decides what the gate ignores, so it must come from code that was already reviewed ([trusted baselines](../ci.md#trusted-baselines)):

- Take it from a run on your protected `main` branch, for example that run's `crab-results` artifact. Never read it from the pull request's own files.
- Produce it with the same repository URL and folder name, the same CRAB commit or image digest, and the same engines and databases. After you change the CRAB commit, take a new baseline from `main`.
- Credential findings match a baseline only when both scans had the same `CRAB_CREDENTIAL_KEY` ([credential identity](../integrations.md#credential-identity)).

In GitHub Actions, two more points apply. The action requires the `new-since` baseline, like the policy and exceptions files, to be inside the workspace ([GitHub Actions](../ci.md#github-actions)), so a baseline file that a step downloads into the workspace is scanned along with your code. And a pull request runs the workflow file and the `.crab/` files from its own branch, so its author can change the policy, the exceptions and the scanner commit. A CODEOWNERS entry on its own only requests reviewers. To require the review, add CODEOWNERS entries that name your security team for `/.github/workflows/`, `/.crab/` and the CODEOWNERS file itself (for example `/.github/CODEOWNERS`). Give that team write access, because GitHub ignores code owners without it ([about code owners](https://github.com/github/docs/blob/main/content/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-code-owners.md)). Then, in a branch ruleset for `main`, require a pull request before merging, require review from Code Owners, dismiss stale approvals when new commits are pushed (or require approval of the most recent push), and require the status check `crab` (the job id in the workflow above). These repository settings were not tested for this guide. This guide does not wire a baseline download into the workflow, because no such workflow was run for this revision.

### 11. Decide between fixing and asking security for an exception

Fix the code whenever you can. An exception is a reviewed decision about one finding, recorded by its fingerprint, and someone other than the author of the change should approve it.

| Situation | Action | Exception `status` |
|---|---|---|
| The finding is real and you can change the code | Fix it and confirm with a comparable rescan | No exception |
| The evidence is wrong: the flagged code does not do what the rule says | Ask security to confirm | `false_positive` |
| The risk is real and understood, but cannot be fixed yet | Ask security to accept it for a limited time, with a ticket | `accepted`, with `expires` and `ticket` |
| A vulnerable dependency cannot be exploited in your product | Ask security to record why | `not_affected`, with a `justification` |

For `not_affected`, `justification` is required and must be one of `code_not_present`, `code_not_reachable`, `requires_configuration`, `requires_dependency`, `requires_environment`, `protected_by_compiler`, `protected_at_runtime`, `protected_at_perimeter` and `protected_by_mitigating_control`; the other statuses must not have one. This entry accepts the root user that the first scan found:

```bash
cat > exceptions.json <<'EOF'
{"version": 2, "exceptions": [{
  "fingerprint": "347555fe5bce8480b9959ba1034a7c216e35927b993b60334960a3c02d55e1bc",
  "status": "accepted",
  "reason": "The scratch image has no shell or tools; root is accepted until the image is rebuilt.",
  "reviewer": "security@example.com",
  "expires": "2027-03-31",
  "ticket": "SEC-123"
}]}
EOF
venv/bin/crab-risk-scan gate results/first/report.json --exceptions exceptions.json
echo $?
```

```text
{
  "passed": false,
  "source": "default",
  "minimum_severity": "unknown",
  "new_only": false,
  "include_review": true,
  "actionable": 1,
  "suppressed": 1,
  "disabled_findings": 0,
  "violations": [
    {
      "gate": "severity",
      "count": 1
    }
  ],
  "expired_exceptions": [],
  "stale_exceptions": []
}
1
```

`gate` re-evaluates a saved report without scanning. The exception suppresses one finding; the other still fails the policy. From the `expires` date on (the scanner's local date), the exception no longer suppresses the finding, and the report lists it under `expired_exceptions`. The file follows the [exceptions schema](../../crab_risk_scan/schemas/exceptions-v2.schema.json). In your repository it is `.crab/exceptions.json`, protected by code-owner review as described in step 10. Reports list exceptions that have expired or no longer match any finding, so review them when they appear. Credential findings accept an exception only when the scan has the project's `CRAB_CREDENTIAL_KEY` ([credential identity](../integrations.md#credential-identity)). See [policy, exceptions and gates](../integrations.md#policy-exceptions-and-gates). The security team's side of this review is in the [security-team guide](security-teams.md#7-review-exceptions-and-their-expiry).

Do not make a check pass by other means: raising the threshold with `--fail-on`, the action's `fail-on` or the policy's `fail_on`; `--no-fail` (`no-fail: "true"` in the action); `include_review: false`; `rules.disabled` or a `rules.severity` override in the policy; or an edited baseline. Each hides findings from the gate without a review of the finding.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Exit 2 with `producer_failed` lines for engines | `--engines all` or a named engine that is not installed. Install it, or use `auto` and read the coverage table. |
| Exit 2 with `producer_failed` for `trivy` or `osv`, and `database_missing` as the import's reason in the report or the CI summary | A manifest or lockfile is present and the databases are missing. Locally, run `db update` with the same `--cache-dir`. In CI, keep `update-db: "true"` and the cache, or provide a trusted cache. |
| Engines show `not_installed` although you installed them, or a local rescan lacks engine findings such as `B323` | `CRAB_ENGINE_DIR` is not set in this shell (for example a new terminal), is relative, or does not point at the `bin` folder. Set it to the absolute `.../engines/bin`, then check with `crab-risk-scan engines`. |
| An engine fails with `cache_inside_target` | The database cache is inside the scanned folder, or its path passes through a link inside the checkout or the working directory. Move it outside and spell it without such a link. |
| `--output-dir` or `output-dir` refused | The results folder passes through a link inside the checkout, or in CI is not new and empty. Use a folder outside the checkout ([output files and directories](../reporting.md#output-files-and-directories)). |
| The push in step 7 works, but the push in step 8 is rejected because of the `workflow` scope | Over HTTPS, a classic or OAuth token may add or change files in `.github/workflows/` only with the `workflow` scope ([GitHub's scope documentation](https://github.com/github/docs/blob/main/content/apps/oauth-apps/building-oauth-apps/scopes-for-oauth-apps.md)), and a fine-grained token only with write access to the Workflows permission. Run `gh auth refresh -h github.com -s workflow` when gh is your git credential helper, use a token with that scope or permission, push over SSH, or create the same file with the same content in GitHub's web interface and then run `git -C app pull --no-rebase`. This advice comes from GitHub's documentation and gh's help; no push or pull was tested for this guide. |
| The job stops at the image build step | The build needs network access to Docker Hub, Debian, PyPI and GitHub. Read the build step's log. |
| `CRAB scan incomplete (exit 125)` after `pull access denied` or `not found` | `image` and `image-tag` name an image that does not exist or cannot be pulled, for example the default `0.3.2` while it is unpublished. Set them to an image that exists. With `update-db: "true"` the same error stops the step at the database update, and the message says `exit 2`. |
| `CRAB scan incomplete (exit 2)` after a `db update` line such as `trivy: failed <path>`, with no scan output | The database update failed, usually for lack of network or registry access, and the step stopped before the scan. Allow that access, or set `update-db: "false"` and restore a cache that you trust. |
| `the policy file could not be read as JSON` | The file is missing or not valid JSON. `policy` and `exceptions` are relative to the workspace, not to `path`. |
| The SARIF upload fails with "Resource not accessible by integration" | The job lacks `security-events: write`, or `actions: read` in a private repository. On a pull request from a fork GitHub makes the token read-only by default; GitHub's documentation says code scanning still accepts results from `pull_request` runs. Neither case was tested for this guide. |
| Every run says "Coverage is incomplete" | Read the coverage table. Checkov `not_reported` rows for `arm`, `cloudformation` and `kubernetes` come from the `.crab/*.json` files and workflow YAML, as in step 8. Investigate every other row. |
| Every finding is new | The baseline has a different repository URL or folder name. Produce both reports with the same `--repository` and folder, or with `ci` in the same repository. |
| Fixed findings are listed as `unverified` | The rescan is not comparable: a different CRAB version string, a different engine set or engine version (including OSV running in only one scan), a different Trivy database date, an engine error, or a finding imported from a saved report. A different CRAB commit with the same version string does not cause this, and its results are not reliable either. Rescan as described in [step 5](#5-fix-the-finding-and-confirm-it-with-a-comparable-rescan). |

[README](../../README.md) · [CI runner](../ci.md) · [Integrations](../integrations.md) · [Coverage](../coverage.md) · [Detection rules](../detection-rules.md) · [Reporting](../reporting.md) · [Roadmap and migrations](../roadmap.md)
