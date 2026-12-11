# Network policy

CRAB opens network connections for a few operations: connected-mode uploads, workers, engine installation, database updates and Report Analysis with a remote provider. A network policy restricts them to listed HTTPS destinations, or refuses them all. Without a policy, behaviour is unchanged. [Network communication and data handling](data-handling.md) lists the payload, credential and stored files of each operation, including the CI templates.

| Purpose | Operation | Connection |
|---|---|---|
| `upload` | `ci --server` | Report and SBOM upload, with the API token |
| `server` | `worker` | Claim, heartbeat, completion (report, SBOM, job log) and failure calls, with the worker token |
| `git` | `worker --allow-git` | Git fetch of a job's source |
| `engines` | `engines install` | Release assets and Checkov's upstream wheel, SHA-256 verified |
| `databases` | `db update` | OSV database archives |
| `analysis` | `analysis run`, `analysis chatgpt sign-in\|status\|sign-out` | [Report Analysis](analysis.md#providers) requests to the configured remote provider (`https://api.openai.com`, `https://api.anthropic.com`, `https://generativelanguage.googleapis.com`, `https://openrouter.ai` or the origin of your [LiteLLM gateway](analysis-providers.md#litellm-gateway)), with its API key; for the [ChatGPT plan](analysis-providers.md#chatgpt-plan-sign-in-with-chatgpt), `https://api.openai.com` with the signed-in account's token and `https://auth.openai.com` for sign-in, renewal and sign-out. `analysis run` refuses a remote provider under an offline policy, or when the policy does not allow its origin, before any request. Requests carry a key and a body, so redirects are never followed. The replay provider opens no connection. |

Engines open their own connections: `--online` scans, the Trivy database update and pip. CRAB cannot see where they connect, so a policy refuses them unless it sets `engine_network` to `allow` (see [engine traffic](#engine-traffic-and-isolation)).

## Policy file

```json
{
  "version": 1,
  "mode": "restricted",
  "allow": [
    {"origin": "https://crab.example.com", "purposes": ["upload", "server"]},
    {"origin": "https://github.com", "purposes": ["engines"]},
    {"origin": "https://objects.githubusercontent.com", "purposes": ["engines"]},
    {"origin": "https://release-assets.githubusercontent.com", "purposes": ["engines"]},
    {"origin": "https://files.pythonhosted.org", "purposes": ["engines"]},
    {"origin": "https://osv-vulnerabilities.storage.googleapis.com", "purposes": ["databases"]}
  ]
}
```

An offline policy refuses every transfer:

```json
{"version": 1, "mode": "offline"}
```

| Key | Value |
|---|---|
| `version` | `1` |
| `mode` | `offline` (only `version` and `mode`) or `restricted` |
| `allow` | Up to 256 entries, each with exactly `origin` and `purposes` (one or more of the purposes above) |
| `engine_network` | `deny` (default) or `allow` |
| `ca_file` | Absolute path of extra trusted CA certificates (PEM). Accepted only in the system policy, and checked like it (see [path checks](#path-checks)). CRAB reads the certificates once, when it loads the policy. |

An origin is `https://host[:port]`, without path, query, fragment, credentials or wildcard. CRAB compares exact origins: `https://example.com` and `https://example.com:443` are the same origin, while `https://api.example.com` is a different one. Host names are compared in lowercase and in their IDNA (`xn--`) form. A trailing dot, an empty label, percent-encoding, an invalid port and a numeric host that is not a dotted-quad IPv4 address (`127.1`, `0x7f.0.0.1`) are refused. Plain `http` is accepted only for a numeric loopback address such as `http://127.0.0.1:8080` or `http://[::1]:8080`, never for `localhost`, whose address comes from name resolution. Every policy file is at most 64 KiB, has no unknown or duplicate keys and is JSON without comments. The schema is [`network-policy-v1.schema.json`](../crab_risk_scan/schemas/network-policy-v1.schema.json).

## Where CRAB finds policies

| Source | Role |
|---|---|
| System policy: `/etc/crab-risk-scan/network-policy.json` on POSIX, `%ProgramData%\crab-risk-scan\network-policy.json` on Windows | The operator's policy. CRAB reads the Windows location through the known-folder API, not from the environment. CRAB checks the whole path as given, not only the file it resolves to; see [path checks](#path-checks). |
| `CRAB_NETWORK_POLICY=FILE` | An extra restriction |
| `--network-policy FILE` on `scan`, `ci`, `worker`, `engines install`, `db update` and `analysis run` (repeatable) | An extra restriction |

A transfer must be allowed by every loaded policy. If any policy is offline, the result is offline. `engine_network` is `allow` only if every restricted policy says so, and `ca_file` comes only from the system policy. A policy that a checkout, a script or a CI variable supplies can therefore refuse more, never less. The system policy cannot be relocated by flags or environment variables.

A missing system file means that no system policy is configured, but only when nobody else could create it (see below). Any other problem fails the command with exit 2 before any connection: an existing system path that is a dangling link, not a regular file or in an unsafe location, an unreadable or invalid file, a missing `CRAB_NETWORK_POLICY` or `--network-policy` file, or a `ca_file` that cannot be loaded. Network and device paths (`\\host\share`, `//host/share`, `\\?\`) are refused without being opened, because opening them could already authenticate to a remote host. Keep policies, `ca_file` and output folders on local, trusted file systems.

### Path checks

The system policy and its `ca_file` are checked along the path as written, component by component, so an account that cannot write the file also cannot redirect the fixed location to another file.

- **POSIX.** CRAB walks the path from `/` with directory descriptors, never looking a checked component up by name again. Every directory, link and the file must be owned by root or by the account that runs CRAB. A directory must not be writable by group or others, except a sticky directory such as `/tmp`, where others cannot replace entries they do not own. The file must not be writable by group or others. A link is followed only when it passes these checks, and its target is checked the same way, so `/etc -> private/etc` on macOS works. The file is opened without following a link and checked again through the open descriptor. A missing file inside a directory that others can write to, or a link whose target is missing, is an error, not an absent policy; a missing policy reached through trusted links, such as `/etc/crab-risk-scan` on macOS, means no system policy.
- **Windows.** No component may be a symbolic link, junction or other reparse point, and the opened handle must be the regular file that was checked. CRAB does not inspect ACLs: restrict the `%ProgramData%\crab-risk-scan` folder so that only administrators can create or change it.

## Enforcement

| Operation | Under a policy |
|---|---|
| `ci --server` | Checked before connecting. A refused upload is recorded as `reason: network_policy` in `crab-run.json` and reported like any failed upload: a warning, or exit 2 with `--require-upload`. The artifacts are still written. |
| `worker` | The server origin is checked at startup; a refused server exits 2 instead of retrying. The policy file arguments are passed to each scan subprocess. |
| Worker git sources | Checked before name resolution and before git starts, on top of `--git-host` and the address checks. A refused source fails the job. Git connects directly. |
| `engines install` | Every download and every redirect hop must be allowed for `engines`. GitHub release downloads redirect to `objects.githubusercontent.com` or `release-assets.githubusercontent.com`. Bandit and Checkov are installed by pip, which counts as engine traffic. They install only with `engine_network: allow`, and then pip reads no configuration file and no `PIP_*` variable and uses `https://pypi.org/simple`. A refused pip engine keeps its existing installation. |
| `db update` | OSV archives must be allowed for `databases`. The Trivy update runs only with `engine_network: allow`. |
| `scan --online`, `ci --online` | Refused with exit 2 before any engine starts, unless `engine_network` is `allow` |
| `analysis run` | A remote provider's origin must be allowed for `analysis`; otherwise the run exits 2 before any request. The provider checks every request against the policy again, and never follows a redirect. |

Under a policy, CRAB's own connections follow these rules:

- **No proxy.** CRAB connects directly. It ignores `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY` in any letter case, and the operating system's proxy settings. Policy version 1 has no proxy support, so a host that reaches these destinations only through a proxy cannot use a policy yet.
- **TLS.** CRAB verifies the certificate and host name and requires TLS 1.2 or later. It trusts the system certificate store and `ca_file`: the OpenSSL default locations on POSIX, and the Windows CA and ROOT stores (certificates valid for server authentication). `SSL_CERT_FILE`, `SSL_CERT_DIR` and `SSLKEYLOGFILE` are ignored. Some Python builds, such as python.org installers on macOS before *Install Certificates* has run, have no store in the default location; set `ca_file` there.
- **Redirects.** Requests that carry a token or data never follow redirects. Credential-free downloads (`engines` and `databases`) follow at most five redirects, and each hop must be allowed for the same purpose. A redirect from `https` to `http` is refused.
- **Messages.** Diagnostics name only the origin, never a path, query or signed URL. Text returned by a server never repeats the token.

## Engine traffic and isolation

`engine_network: allow` tells CRAB that the network layer confines engine processes, for example a firewall or proxy that admits only the registries and indexes you approved. CRAB itself still checks its own transfers. Without a policy or with `engine_network: allow`, `--online` engines and the Trivy update receive the proxy variables (`HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`) and `SSL_CERT_FILE` and `SSL_CERT_DIR`.

Offline scans use each engine's offline flags, and engines, version probes and Syft run without proxy variables. CRAB does not firewall these processes. For a guarantee, run the scan without a network: `docker run --network none`, a Kubernetes NetworkPolicy, or host firewall rules. The GitHub Action, the Azure Pipelines template and the Jenkinsfile add `--network none` when no server is configured. The GitLab template runs the job in the scanner image on the runner's network. With `server-url`, `serverUrl` or `CRAB_SERVER_URL`, the whole scan container has network access. To keep the scan isolated, scan in one container without a network and upload from a separate step, or enforce egress at the network layer.

## CI templates

The GitHub Action's `network-policy` input and the Azure Pipelines template's `networkPolicy` parameter take an absolute path on the runner or agent. The template mounts that file read-only at `/etc/crab-risk-scan/network-policy.json`, the system policy location, into both the database update container and the scan container. A path inside the workspace or sources directory is refused. Whoever can change the pipeline definition can change this input. For code you do not trust, use a runner or agent whose definition that code cannot change, or a scanner image built with the policy in `/etc/crab-risk-scan/`. For GitLab and Jenkins, mount the policy file at the same location, or build such an image.

A policy controls CRAB's connections, not what the CI system publishes afterwards:

| Platform | Channel | How to turn it off |
|---|---|---|
| GitHub Action | SARIF upload to code scanning | `upload-sarif: 'false'` |
| GitHub Action | Results folder as a workflow artifact | `artifact-name: ''` |
| GitHub Action | Job summary and annotations, written by `ci` | Part of the run log. `annotations: 0` stops the annotations. |
| Azure Pipelines | `CodeAnalysisLogs` and `crab-results` artifacts; `task.uploadsummary` | Remove the publish steps from a copy of the template |
| GitLab | Job artifacts and the Code Quality report. `crab-gate` reads the artifacts. | Run the gate in the scan job, then remove `artifacts:` |
| Jenkins | `archiveArtifacts` and `recordIssues` | Remove the steps from a copy of the Jenkinsfile |
