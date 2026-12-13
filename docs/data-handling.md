# Network communication and scan data handling

This page lists what each CRAB operation sends over the network, where it goes, which credential it uses, which report fields reveal metadata and what stays on disk. A default scan opens no connection of its own: engines run with their offline flags, and everything a CI job publishes goes through the CI system ([standalone and connected modes](ci.md#standalone-and-connected-modes)). Each row is short and links to the page that owns the details. The [network policy](network.md) restricts or refuses the connections that CRAB itself opens.

> **Verified revision.** The commands on this page were checked on 11 December 2026 against commit [`ab84458962de6b4b8348a3b35a30b7c626281975`](https://github.com/jarhu/crab-risk-scan/commit/ab84458962de6b4b8348a3b35a30b7c626281975) (CRAB 0.3.2 plus unreleased changes), installed from source on Linux with no engines. The [isolated scan](#isolated-scan) ran under `unshare -rn` (no network) with an offline policy and `--engines none`, and `--online` was refused. The [approved upload](#approved-server-upload) ran against a stub server on `127.0.0.1` with a restricted policy, and again with an offline policy. The `docker run` form ran with a test image that holds CRAB from source and no engines, not with the scanner image. A live GitHub workflow and real engines were not run: the [GitHub Actions example](#github-actions-without-sarif-or-artifacts) was checked only against the text of `action.yml` at that commit and at `v0.3.2`.

## What leaves the scan environment

| Operation | Trigger | Default | Destination | Payload | Credential source |
|---|---|---|---|---|---|
| Local scan and reports | `scan`, `report`, `gate`, `remediation`, `sbom`, `analysis preview`, and `ci` without `--server` | On | None. CRAB opens no connection, and engines run with offline flags and without proxy variables. | None | None |
| Connected CI upload | `ci --server URL --project KEY` | Off | `POST URL/api/v1/projects/KEY/scans` | Report, the checkout or single-image SBOM when generated, `source: runner`; on CI also the platform and run URL. Three `X-Crab-*` headers. See [the upload rules](ci.md#standalone-and-connected-modes). | `--token` or `CRAB_TOKEN`, a `scan:upload` token. Never printed or recorded. |
| Engine installation | `engines install` | Off | GitHub release downloads and Checkov's upstream wheel ([origins](network.md#policy-file)). Bandit and Checkov are installed by pip, which chooses its own destinations. Under a policy, pip runs only when the policy sets `engine_network` to `allow`, and then uses `https://pypi.org/simple` ([enforcement](network.md#enforcement)). | Download requests. No scan data. | None for CRAB's downloads. pip: its own configuration and environment without a policy; no pip configuration file and no `PIP_*` variable under a policy. |
| Installing CRAB and building images | `pip install`, `docker build` | Off | See [network access by step](guides/system-owners.md#network-access-by-step) and [install CRAB](guides/code-owners.md#1-install-crab) | Package and image downloads | Your pip and Docker configuration |
| Database update | `db update` | Off | OSV: `https://osv-vulnerabilities.storage.googleapis.com/ECOSYSTEM/all.zip`. Trivy: the registries Trivy chooses; CRAB does not override them ([details](guides/code-owners.md#before-you-start)). Under a policy, the Trivy update runs only when the policy sets `engine_network` to `allow`. | Download requests. With a target folder, only the ecosystems found in it are requested, so the URLs show which package ecosystems the project uses. | None |
| Online scanning | `scan --online`, `ci --online` | Off | Chosen by each engine; CRAB cannot see them | Chosen by each engine | CRAB passes none. Engines get a private `HOME` and the proxy and TLS variables. |
| Workers | `worker --server URL` | Off | `URL/api/v1`: claim, heartbeat, complete and fail calls | Worker name (the host name by default) and capabilities; on completion the report, the SBOM and the end of the job log (at most 65,536 characters); on failure the error (at most 2,000 characters) and the log's end | `--token` or `CRAB_WORKER_TOKEN`, a `worker` token |
| Worker Git sources | `worker --allow-git` and a job with a Git source | Off | Any host whose addresses are not loopback, link-local, unspecified, multicast or reserved; private addresses pass. With `--git-host` or `CRAB_GIT_HOSTS`, only the hosts listed. Under a policy, the URL must also be allowed for `git`. | Git fetch of the job's URL and ref | None. Git runs with credential helpers emptied and a minimal environment. |
| Report Analysis | `analysis run`, `analysis chatgpt sign-in\|status\|sign-out` | Off; `run` needs the preview's digest as consent | The configured provider ([purposes](network.md)) | The [fields sent](analysis.md#fields-sent-and-not-sent) and redacted excerpts, one finding per request | The provider key from the variable named in the configuration, or the [ChatGPT token store](analysis-providers.md#chatgpt-plan-sign-in-with-chatgpt) |
| Server | `serve` | — | Its PostgreSQL server, when `--database` or `CRAB_DATABASE_URL` names one; the default SQLite file is local. The server code opens no other outbound connection; it receives uploads, worker calls and browser requests. | — | — |

Notes:

- **Server jobs never run online.** Job options accept only `engines`, `sbom` and `fail_on`, and the worker never passes `--online`.
- **Online Trivy image scans.** An offline `trivy-image` scan reads the image from the local Docker, containerd or Podman store. `--online --image REF` drops that restriction, so Trivy can pull the image from its registry.
- **Online Checkov and Helm.** With `--online`, Checkov also renders Helm charts with `helm template --dependency-update`, which downloads chart dependencies from the repositories the chart names and writes them into the target.
- **Proxy variables.** Plain HTTP worker requests and CI uploads to loopback addresses bypass proxies. Without a policy, other CRAB connections honour `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` from the environment, so whoever sets the environment can redirect them through a proxy. Under a policy, CRAB connects directly ([enforcement](network.md#enforcement)).
- **`CRAB_CREDENTIAL_KEY`** is a local input of the scan and the worker's scan subprocess. CRAB uses it to compute credential fingerprints and never sends it.

### GitHub Action

| Step | Network | Sends | Credential source |
|---|---|---|---|
| Image pull, by the first `docker run` | The runner's | Pulls `image:image-tag` from its registry (default `ghcr.io/jarhu/crab-risk-scan`) | The runner's Docker credentials |
| Database update container, with `update-db: 'true'` | The runner's; it runs before `--network none` is added | As `db update` above | None. It gets the cache, the read-only workspace and the `GITHUB_*` variables, but not `CRAB_TOKEN` or `CRAB_CREDENTIAL_KEY`. |
| Scan container | `--network none` without `server-url`; the runner's network with it | Nothing, or the connected upload above | `CRAB_TOKEN` from `token`, only with `server-url`. `CRAB_CREDENTIAL_KEY` from `credential-key` is passed by name and never sent. The `credential-key` input is on `main` after `v0.3.2` and is in no release yet. |
| SARIF upload, with `upload-sarif: 'true'` (default) | GitHub | `report.sarif` to code scanning | The workflow token, which needs `security-events: write` |
| Artifact upload, with a non-empty `artifact-name` (default `crab-results`) | GitHub | The whole results folder, including `crab-run.json` and any SBOM | The Actions runtime token |
| Job summary, annotations and outputs | GitHub, as part of the run | `report.md` in the job summary, up to `annotations` annotations, the outputs | — |
| Job log | GitHub, as part of the run | The scan's console summary: target, revision, branch, policy result, coverage, owners and services, image digests, the results folder path and the upload result. Also the result of the policy step. | — |

The other templates isolate the scan as follows. The CI publication channels and the switches that turn them off are listed in the [network policy guide](network.md#ci-templates).

| Template | Scan network |
|---|---|
| Azure Pipelines | `--network none` without `serverUrl` |
| Jenkins | `--network none` without `CRAB_SERVER_URL` |
| GitLab CI | The job runs in the scanner image on the runner's network |

## Report and SBOM fields that reveal metadata

Reports contain CRAB-curated messages and structured fields only ([security notes](reporting.md#security-notes)). They still describe the project. `report.json` and the server upload carry every field; the last column names the main other places.

| Fields | Reveal | Also in |
|---|---|---|
| `target`, `repository`, `branch`, `revision` | Folder name, repository URL, branch and commit | Markdown and HTML reports, SARIF, job summary and console |
| Finding `path`, `line`, `rule`, `message` | File layout and where problems are | Every report format (CSV has a title instead of the message), SARIF, annotations, Code Quality file |
| Finding `package` (with `purl`), `manifest`, `fixed_version` | Dependencies, their versions and manifests | Package names, versions and fixed versions also in the other report formats and SARIF |
| Finding `exception`: `reviewer`, `reason`, `ticket`, `justification` | Who accepted a risk and why | Markdown report and job summary, HTML, DOCX, SARIF |
| Finding `ownership`: `owners`, `services`; the report's `ownership` block | Team handles or e-mail addresses from CODEOWNERS or the service map, and service names | Markdown report, job summary and console, so the job log |
| Image fields: `image_reference`, `image_digest`, `repository_names` | Image names, registry hosts and digests | Digests also in the Markdown and HTML reports and SARIF |
| `runtime_assessments` | Host or workload identities from Docker Bench evidence | As the finding location in the Markdown and HTML reports |
| `dependency_graphs` | Manifest paths | — |
| `reachability` | Called symbols and their locations | — |
| `fingerprint` | Contains no source text. Source findings use an unkeyed SHA-256 that includes a hash of the flagged lines; credential findings use an HMAC-SHA256 of those lines keyed with `CRAB_CREDENTIAL_KEY`. | Every report format and the job summary (Markdown, HTML and DOCX tables show the first 12 characters), SARIF, Code Quality file |
| `crab-run.json`: `platform`, `run_url`, `upload` | CI platform, run URL, server URL, project and upload result | Not in the report: results folder and artifact. The upload carries the platform and run URL. |
| `X-Crab-Scan-Root` header | The scanned directory below the CI workspace | Not in the report: upload only |
| SBOM source name and version, components | Folder name or image digest, revision, packages and file paths relative to the scanned folder | Not in the report: `sbom*.json` in the results folder and artifact; the checkout or single-image SBOM in the upload |
| `gl-code-quality-report.json` | Rule, message, path, line and fingerprint per finding | Not in the report: written by `ci` on every platform, so in the results folder and artifact |
| Worker name | The worker's host name unless `--name` is set | Not in the report: the server's worker list and job records |

Never included: source fragments, secret values and tokens. CRAB does not read the operating-system user name, and the DOCX author is always `crab-risk-scan`. Two opt-in files are exceptions: `--keep-raw DIR` copies raw engine reports, which can hold source fragments and secret values ([keeping raw engine reports](integrations.md#keeping-raw-engine-reports)), and the [analysis preview](analysis.md#preview-the-payload) holds redacted source excerpts. Do not publish either as a CI artifact.

## What stays on disk

| Location | Holds | CRAB protection | Operator responsibility |
|---|---|---|---|
| Results folder (`--output-dir`, `--output`) | Reports, SBOMs, `crab-run.json`, `gl-code-quality-report.json` | Files 0600 and new folders 0700 on POSIX; link checks ([output files](reporting.md#output-files-and-directories)) | Choose a folder outside the checkout; delete it when done |
| `--keep-raw DIR` | Raw engine reports | Folder 0700 and files 0600 on POSIX; no report links to it | Keep it private and short-lived |
| Engine folder (`engines install --dest`, found through `CRAB_ENGINE_DIR`) | Engine binaries and pip environments. No scan data. | Integrity manifest in strict mode ([engine integrity](integrations.md#engine-integrity-manifest)) | Restrict who can change it |
| Database cache (`--cache-dir`, `CRAB_CACHE_DIR`, or `crab-risk-scan` in the user cache folder) | Public advisory databases | — | Keep it outside the checkout and protect it from changes |
| Temporary engine workspaces | Engine working folders and reports during a run | Private folders in the system temporary folder, removed after the run | Keep the temporary folder local |
| Analysis preview and output | Redacted source excerpts (preview); model answers (output) | New file, 0600 on POSIX | Keep both private |
| ChatGPT token store | Tokens of the signed-in account | Owner-only folder, or DPAPI on Windows ([locations](analysis-providers.md#chatgpt-plan-sign-in-with-chatgpt)) | Sign out when no longer needed |
| Server database and volumes | See [what runs where](guides/system-owners.md#what-runs-where) | New SQLite folders 0700 and database files 0600 on POSIX; link checks ([SQLite data directory](server.md#sqlite-data-directory)) | Define retention and deletion |
| Server: `findings`, `finding_history`, `exceptions`, `workers`, `login_failures` tables | Finding fields above, their history, exception reviewers and reasons, worker names, user names and client addresses of failed sign-ins, and SHA-256 digests of name and address pairs, which can be linked back to them | — | Included in backups |
| Server access log | Uvicorn writes client addresses and request paths to stdout, where the Docker log driver keeps them | — | Configure the log driver's rotation |
| CI artifacts, code scanning alerts, job summaries and caches | Everything the CI publication channels carry | — | They follow the CI platform's visibility and retention settings |

By default CRAB has no automatic expiry: scans, findings, finding history and job logs stay until their project is deleted, which removes them with it. With `CRAB_RETAIN_SCANS` and `CRAB_RETAIN_JOB_DAYS` the scheduler deletes older scans, with their findings, reports and SBOMs, and old finished jobs with their logs. Finding history keeps each finding's rule, path, severity, owners and lifecycle after its scans are deleted. An administrator can delete a single scan, for example one whose report holds data that should not have been stored ([retention and deletion](server.md#retention-and-deletion)). The scheduler also prunes expired sign-in failure records, and expired sessions are deleted at the next sign-in. Backups contain every report and SBOM stored when they were taken ([back up and restore](guides/system-owners.md#back-up-and-restore)).

## Network policy: implemented controls and limits

The network policy from [#94](https://github.com/jarhu/crab-risk-scan/issues/94) is implemented on `main` after `v0.3.2` and is in no release yet. Every commit since `v0.3.2` reports the version 0.3.2, so build CRAB from a commit you reviewed ([install CRAB](guides/code-owners.md#1-install-crab), [GitHub Actions from a commit](guides/code-owners.md#8-add-crab-to-github-actions)). Its controls ([enforcement](network.md#enforcement)):

- **Purposes.** Each destination is allowed for named purposes only: `upload`, `server`, `git`, `engines`, `databases`, `analysis`.
- **Modes.** `offline` refuses every transfer; `restricted` allows listed HTTPS origins.
- **No proxy.** CRAB connects directly and ignores proxy variables.
- **TLS.** Certificate and host name checks, TLS 1.2 or later.
- **Redirects.** Never followed for requests with a token or a body.
- **`--online`.** Refused with exit 2 unless `engine_network` is `allow`.

The CI isolation does not depend on the policy and is in `v0.3.2`: the GitHub Action, without `server-url`, runs the scan with `--network none`.

Not provided by CRAB:

- Confining engine processes. Use the network layer ([engine traffic](network.md#engine-traffic-and-isolation)).
- Proxy support in policy version 1.
- Control of what the CI platform publishes.
- Control of the scanner image pull.
- Filtering of inbound traffic to the server.
- Expiry of finding history, and expiry of scans by age rather than by count.
- Removing individual fields from uploads.

## Examples

### Isolated scan

An offline policy:

```json
{"version": 1, "mode": "offline"}
```

Save it outside the checkout, for example as `~/crab/offline.json`, and run from outside the checkout. This needs a CRAB built after `v0.3.2`:

```sh
unshare -rn crab-risk-scan scan ./app --network-policy ~/crab/offline.json --output-dir ~/crab/results
echo $?
```

`unshare -rn` runs the scan in a new network namespace with no network, where Linux allows unprivileged user namespaces. The exit status follows the policy: 0 passed, 1 failed, 2 incomplete. In the verified run, the demo fixture with `--engines none` exited 1 and wrote five report files. With `--online` added, CRAB exits 2 with `--online is refused by the network policy`.

With the scanner image, `--network none` gives the same isolation ([scanner image](ci.md#scanner-image)). Create the two host folders first: Docker creates missing ones as root, and the container, which runs under your uid, then cannot write the results. This form ran with a test image, not the scanner image:

```sh
mkdir -p "$HOME/crab-results" "$HOME/crab-cache"
docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges --user "$(id -u):$(id -g)" -e HOME=/tmp \
  -v "$PWD:/work:ro" -v "$HOME/crab-results:/out" -v "$HOME/crab-cache:/cache" \
  crab-risk-scan ci . --output-dir /out --cache-dir /cache
```

### Approved server upload

A restricted policy that allows only the upload to your server:

```json
{
  "version": 1,
  "mode": "restricted",
  "allow": [
    {"origin": "https://crab.example.com", "purposes": ["upload"]}
  ]
}
```

Take `CRAB_TOKEN` from the CI secret store or the environment, never from the command line:

```sh
crab-risk-scan ci ./app --server https://crab.example.com --project demo-service \
  --network-policy ~/crab/upload.json --require-upload --output-dir ~/crab/results
```

Read the result in `crab-run.json`: `upload.status` is `uploaded` or `failed`. A destination the policy refuses gives `upload.reason` `network_policy`, and with `--require-upload` the run exits 2. In the verified run against a loopback stub, the upload succeeded with HTTP 201, the token appeared neither in the results folder nor in the output, and the same run under the offline policy gave `network_policy` and exit 2.

### GitHub Actions without SARIF or artifacts

```yaml
permissions:
  contents: read
jobs:
  crab:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false
      - uses: actions/cache@v6
        with:
          path: ${{ runner.temp }}/crab-cache
          key: crab-db-${{ github.run_id }}
          restore-keys: crab-db-
      - uses: jarhu/crab-risk-scan/integrations/github-actions@v0.3.2
        with:
          cache-dir: crab-cache
          upload-sarif: 'false'
          artifact-name: ''
          annotations: '0'
```

These inputs decide what the job publishes and whether the scan has a network:

| Input | Default | Here |
|---|---|---|
| `upload-sarif` | `true` | `false`: no code scanning upload, so no `security-events: write` |
| `artifact-name` | `crab-results` | Empty: no workflow artifact |
| `annotations` | `50` | `0`: no annotations |
| `server-url` | `""` | Not set: the scan container runs with `--network none` |
| `update-db` | `false` | Not set: the cache must already hold the databases |

The job summary, the action's outputs and the job log are still written. Restore a trusted database cache, or set `update-db: 'true'`: that step runs in its own container with network access before the isolated scan. Without the databases, an applicable dependency engine makes the scan incomplete. The default image may not be pullable ([use a published image](guides/code-owners.md#use-a-published-image-instead)); to build the image from a reviewed commit, follow [GitHub Actions from a commit](guides/code-owners.md#8-add-crab-to-github-actions).

## Operator checklist

- Isolate the scan at the network layer: `--network none`, a Kubernetes NetworkPolicy or host firewall rules.
- Choose a network policy: offline for scans, restricted for uploads, workers and downloads. pip engines and the Trivy update also need `engine_network: allow`.
- Restrict who can read CI artifacts, code scanning alerts and job logs.
- Define retention and deletion for the server database (`CRAB_RETAIN_SCANS`, `CRAB_RETAIN_JOB_DAYS`), its backups, CI artifacts and logs.
- Protect `CRAB_CREDENTIAL_KEY`, `CRAB_TOKEN`, worker tokens and provider keys in a secret store.

[Network policy](network.md) · [CI runner](ci.md) · [Report formats](reporting.md) · [Report Analysis](analysis.md) · [Server reference](server.md) · [System owners](guides/system-owners.md) · [Roadmap and migrations](roadmap.md)
