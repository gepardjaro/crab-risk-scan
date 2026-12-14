# Deploy and operate a self-hosted CRAB server

This guide is for the system owner: the person who installs CRAB for an organization, decides who may use it and keeps it running. It walks through one supported deployment, Docker Compose with SQLite on a single Linux host, from a fresh checkout to a verified scan. It then covers routine operation, backups, upgrades and recovery. The [server reference](../server.md) remains the source for every setting, role and limit, and the [API reference](../api.md) for every endpoint.

> **Verified revision.** Every command in this guide was run on 9 December 2026 against commit [`664f1f41a4039fb3a1f434d7481fee9ea42b7a71`](https://github.com/jarhu/crab-risk-scan/commit/664f1f41a4039fb3a1f434d7481fee9ea42b7a71) (CRAB 0.3.2 plus unreleased changes), with both images built from source. The host was a GitHub-hosted Ubuntu 24.04 runner on `linux/amd64` with Docker Engine 28.0.4, Compose 2.38.2, Buildx 0.39.1, bash 5.2, curl 8.5 and jq 1.7. The commands ran as an unprivileged user in the `docker` group, with `sudo` for the one command that needs it; a script typed the passwords at the prompts. The [upgrade](#upgrade) and [rollback](#roll-back-an-upgrade) were rehearsed with SQLite from `v0.3.2` to that commit; the PostgreSQL commands ran on that commit. Other revisions can behave differently: read the [migration notes](../roadmap.md) of the revision you deploy.

## Choose a deployment

| | Standalone runner | Self-hosted server |
|---|---|---|
| Components | `crab-risk-scan scan` or `crab-risk-scan ci`, from the scanner image or a Python installation, once per scan | `crab-risk-scan serve` (API, WebUI and scheduler), one or more `crab-risk-scan worker` processes on the scanner image, and SQLite or PostgreSQL |
| Results | Report files and CI artifacts that you keep | The server database: scans, finding history, exceptions, jobs, schedules and dashboards |
| Pass or fail | The pipeline acts on the exit status | Uploaded scans keep the result of their pipeline's gate. A job scan records its policy result for review; no pipeline enforces it. |
| Secrets to protect | An optional upload token and credential key in the CI system | Passwords, sessions, API tokens, the instance-wide worker token, the credential key, the database password and the backups |
| Choose it when | Each repository's pipeline is the control point and CI artifacts are enough history | Several projects need shared history, triage and dashboards, or the server should scan repositories on a schedule |

The two combine. A CI runner can upload every result to the server with a project token ([connected mode](../ci.md#standalone-and-connected-modes)): the pipeline still gates, and the server keeps the history. A server job and a CI upload of the same branch form separate history streams.

SQLite, the default, keeps the database in one file in the `crab-data` volume and suits one API instance with a moderate number of users; its write transactions serialize. Use PostgreSQL for many concurrent users or several API instances ([PostgreSQL](#use-postgresql)). Choose before you go live: CRAB has no tool that copies an SQLite database to PostgreSQL, so switching starts with an empty database.

## What runs where

```mermaid
flowchart LR
  clients["Browsers, API clients, CI uploads"] -->|HTTPS| proxy["Your TLS reverse proxy"]
  proxy -->|"127.0.0.1:8080, frontend network"| api["api: API, WebUI, scheduler"]
  worker["worker: scans with the pinned engines"] -->|"workers network, internal"| api
  api -->|"database network, internal"| db[("db: PostgreSQL, optional")]
  scan[/"./scan, read-only"/] --> api
  scan --> worker
  cache[("crab-cache volume")] --> worker
  data[("crab-data volume")] --> api
```

| Location | Holds | Protect and back up |
|---|---|---|
| `crab-data` volume, `/var/lib/crab` in `api` | The SQLite database `crab.db`: users and password hashes, digests of sessions and API tokens, projects, memberships, stored reports and SBOMs, findings and their history, exceptions, jobs with their log tails, schedules | [Database backup](#back-up-and-restore). With PostgreSQL the records live in `crab-postgres` instead. |
| `crab-postgres` volume (PostgreSQL only) | The same records | `pg_dump` |
| `crab-cache` volume, `/opt/crab/cache` in `worker` | Trivy and OSV-Scanner advisory databases, 3.7 GB in the verified run | No backup: rebuild it with `db update` and keep the hashes as evidence |
| `./scan` (`CRAB_SCAN_DIR`), `/scan` read-only in `api` and `worker` | The repository snapshots that path jobs scan | Your source control is the backup |
| `/tmp` in `worker`, an in-memory file system of 2 GiB | Each job's private directory: Git checkouts, engine reports and the report before upload | Removed after each job |
| Images `crab-risk-scan-server:local` and `crab-risk-scan:local` | CRAB, the WebUI and the engines | Keep the previous images when you upgrade |
| `.env` beside `compose.yaml` | The worker token, the credential key and other settings, such as a database password | Your secret store, separately from database backups |
| `compose.override.yaml`, if you add one | Your changes to the Compose services | With your configuration |

## Access boundaries

- **Network.** Compose publishes the API on `127.0.0.1:8080` only (`CRAB_BIND`, `CRAB_PORT`), and the server speaks plain HTTP. Put a [TLS reverse proxy](#put-a-tls-reverse-proxy-in-front) in front before anyone connects from another machine. The `workers` and `database` networks are internal and have no route outside Docker: workers reach only the API, and only the API reaches PostgreSQL. Scans therefore cannot reach the internet, and the preparation steps that need it run in separate containers.
- **People.** Administrators create projects and users, set each project's scan path, and see the workers and the job queue. Project maintainers run jobs inside their project's scan path, triage findings, and manage schedules, members and project tokens. Viewers read. Projects that a user cannot see answer 404. See [users and roles](../server.md#users-and-roles).
- **Tokens.** API tokens have the scope `scan:upload` (CI uploads), `read` (reporting) or `worker`. A worker token can claim the jobs of every project and receives their source: treat it as an instance-wide credential. The server stores only a digest of each token and shows the secret once. See [API tokens](../server.md#api-tokens).
- **Source.** The API accepts path jobs only inside `CRAB_SCAN_ROOTS` (`/scan` in Compose), and the worker only inside its `--scan-root` (`/scan`). A maintainer's job must also stay inside the project's `scan_path`, which only administrators set. Every worker can read all of `./scan`, so keep only repositories that this deployment may scan there. Git sources stay off until you [enable them](#enable-git-sources).
- **Engines.** Engines run in the worker container with a restricted environment, a private working directory, a timeout and resource limits. They parse untrusted files and are not sandboxed from the rest of the container, which includes all of `./scan` and the worker's environment. The container drops all Linux capabilities and sets `no-new-privileges`.
- **Credential key.** Exceptions for credential findings need `CRAB_CREDENTIAL_KEY` on the scanning process, and all workers of a deployment share one key. See [keep the credential key](#keep-the-credential-key).

## Network access by step

| Step | Network access | Destinations |
|---|---|---|
| [Build the images](#2-build-the-images) and every upgrade | Yes | Docker Hub (base images pinned by digest), Debian package mirrors, the npm registry, PyPI and GitHub release downloads for the pinned engines |
| [Prepare the vulnerability databases](#6-prepare-the-vulnerability-databases) and every refresh | Yes | The OSV database storage and the registry from which Trivy downloads its databases |
| Start the services, provision access, scan local paths, back up, restore | No external access | The host's loopback address and the Docker networks. The worker calls the API over the internal network. |
| [Git sources](#enable-git-sources) | Yes, from the worker to your Git host | Only the hosts in `CRAB_GIT_HOSTS` |
| CI uploads | Yes, from CI to the server | Your proxy |

A [network policy](../network.md) restricts or refuses the connections that CRAB itself opens, such as database downloads and worker calls. The Compose worker calls the API as `http://api:8080`, which a network policy refuses: under a policy, give the worker an HTTPS endpoint ([workers](../server.md#workers)). For what each step sends and which credential it uses, see [network communication and data handling](../data-handling.md#what-leaves-the-scan-environment).

## Deploy with Docker Compose and SQLite

You need a Linux host with Docker Engine, the Compose v2 and Buildx plugins, bash, git, curl 7.76 or newer and jq, and about 10 GB of free disk space for the images, the databases and the build cache. Run the commands as a user who may use Docker and `sudo`, in one bash session, from the checkout.

### 1. Check out a reviewed revision

```bash
git clone https://github.com/jarhu/crab-risk-scan.git
cd crab-risk-scan
git checkout --detach 664f1f41a4039fb3a1f434d7481fee9ea42b7a71
git rev-parse HEAD
```

Use a release tag or a commit you have reviewed, and record its full hash: the API reports only the package version, which stays the same between releases. Compose takes the project name `crab` from `compose.yaml`, which also fixes the image tags, so run one CRAB deployment per Docker daemon.

### 2. Build the images

```bash
docker compose build
docker image inspect --format '{{index .RepoTags 0}} {{.Id}}' crab-risk-scan-server:local crab-risk-scan:local
```

Record both image IDs. The builds pin their base images and Python packages, verify the engine downloads and leave PowerShell out of the scanner image.

### 3. Check the engines

```bash
docker run --rm --network none crab-risk-scan:local engines --json | jq -r '.[] | [.name, .version, .status] | @tsv'
```

```text
opengrep	2.0.0	ok
bandit	1.9.4	ok
gitleaks	8.28.0	ok
checkov	3.2.495+crab.1	ok
shellcheck	0.11.0	ok
psscriptanalyzer		not_installed
trivy	0.76.2	ok
osv-scanner	2.7.1	ok
syft	1.32.0	ok
```

The command exits 0 even when an engine is missing, so read every row. PSScriptAnalyzer needs PowerShell. If your repositories contain PowerShell, build the worker with `docker compose build --build-arg INSTALL_PWSH=true worker`; otherwise those files are not analyzed and the scan's coverage says so.

### 4. Start the API and set the administrator password

```bash
mkdir -p scan
docker compose up -d --wait api
curl -fsS http://127.0.0.1:8080/api/v1/health; echo
docker compose exec api crab-risk-scan admin set-password admin
```

```text
{"status":"ok","version":"0.3.2"}
Password updated for admin; sessions revoked.
```

Create `./scan` before the first start: Docker creates a missing bind-mount directory owned by root, and you could not stage repositories in it later without `sudo`. `set-password` asks for the new password twice; passwords have 10 to 1024 characters. Leave `CRAB_ADMIN_PASSWORD` unset: on the first start with an empty database the server then creates `admin` with an undisclosed random password, and no password stays in `.env` or in the container's environment. In a script, pass the password on standard input with `docker compose exec -T api crab-risk-scan admin set-password admin --password-stdin`.

### 5. Create the worker credentials and start the worker

```bash
umask 077
docker compose exec api crab-risk-scan admin create-token compose-workers --scope worker --output-file /var/lib/crab/worker.token
printf 'CRAB_WORKER_TOKEN=%s\n' "$(docker compose exec -T api cat /var/lib/crab/worker.token < /dev/null)" >> .env
docker compose exec api rm /var/lib/crab/worker.token
printf 'CRAB_CREDENTIAL_KEY=%s\n' "$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')" >> .env
docker compose up -d worker
docker compose exec -T worker sh -c 'test "${#CRAB_CREDENTIAL_KEY}" -eq 64 && echo "worker has a 64-character key"' < /dev/null
```

```text
worker has a 64-character key
```

The token moves from a file in the data volume into `.env`, which `umask 077` makes readable by you alone and which `.gitignore` and `.dockerignore` exclude. Removing the file keeps the token out of database volume backups. `< /dev/null` stops `docker compose exec -T` from reading the following lines when you paste several commands at once. `compose.yaml` passes `CRAB_CREDENTIAL_KEY` from `.env` to the workers. The key, 32 random bytes as 64 hexadecimal characters, gives credential findings a stable identity, so that exceptions and comparisons can match them; [keep it](#keep-the-credential-key) as carefully as the token. After you change `.env`, apply it with `docker compose up -d`, which recreates the container; `docker compose restart` keeps the old environment.

### 6. Prepare the vulnerability databases

```bash
docker compose stop worker
docker run --rm --network bridge -v crab_crab-cache:/opt/crab/cache crab-risk-scan:local db update
docker compose start worker
mkdir -p ../crab-evidence
docker run --rm --network none -v crab_crab-cache:/opt/crab/cache:ro --entrypoint sh crab-risk-scan:local \
  -c 'cd /opt/crab/cache && find . -type f -exec sha256sum {} +' > ../crab-evidence/cache-sha256.txt
```

```text
trivy: updated /opt/crab/cache/trivy
osv: updated 10/10 ecosystems (npm, PyPI, crates.io, Go, Maven, NuGet, RubyGems, Packagist, Pub, Hex)
```

The worker's network has no internet access, so a separate container on Docker's default bridge network fills the `crab_crab-cache` volume (`<project>_crab-cache` for another project name). The cache held 3.7 GB afterwards. Stopping the worker keeps scans from reading a database while it changes. The engine versions are pinned, the advisory data is not: `cache-sha256.txt` records which data later scans used, and reports name the Trivy database date in the rule pack, for example `trivy-db-v2@2026-12-09` for [current filesystem scans](../integrations.md#engines). The server reference describes another way, building the databases into the worker image, which only a new, empty cache volume receives ([Docker Compose](../server.md#docker-compose)). See also [offline databases](../integrations.md#offline-databases).

### 7. Stage a repository

```bash
mkdir -p scan/demo
cp -R examples/demo/. examples/inventory/. scan/demo/
sudo chgrp -R 10001 scan
chmod -R u=rwX,g=rX,o= scan
```

This copies the shipped [demo](../../examples/demo) and [inventory](../../examples/inventory) fixtures: a Dockerfile, a Python file and an npm manifest with a lockfile for a synthetic package. The API and the worker run as user and group 10001 and see the mounted files' own permissions. Group read access lets them read the files without opening them to other local users; if a group on the host already uses ID 10001, its members can read them too. Only root, or a member of that group, can give the files to group 10001, hence `sudo`. Keep real checkouts current with your own process: CRAB never writes to `./scan`.

### 8. Provision project access

These helper functions keep passwords and session tokens off command lines, where other users of the host could see them in the process list. `crab_login` reads the password without echo and stores the session as a curl header file in a private temporary directory.

```bash
API=http://127.0.0.1:8080/api/v1
CRAB_TMP=$(mktemp -d)
crab_login() {   # crab_login USER: prompts for the password, keeps the session in $CRAB_TMP/USER
  local password
  read -rsp "Password for $1: " password; echo
  printf '%s' "$password" | jq -Rc --arg user "$1" '{username: $user, password: .}' |
    curl --fail-with-body -sS -H 'Content-Type: application/json' --data @- "$API/auth/login" |
    jq -r '"Authorization: Bearer " + .token' > "$CRAB_TMP/$1"
}
crab_api() {     # crab_api USER CURL-ARGUMENTS...: calls the API with that user's session
  local user=$1; shift
  curl --fail-with-body -sS -H @"$CRAB_TMP/$user" -H 'Content-Type: application/json' "$@"
}
```

As the administrator, create the project with its scan path, create a user and make that user the project's maintainer:

```bash
crab_login admin
crab_api admin --data '{"key": "demo", "name": "Demo", "scan_path": "/scan/demo"}' "$API/projects" | jq -c '{key, name, scan_path}'
read -rsp 'Password for the new user alice: ' PW; echo
ALICE=$(printf '%s' "$PW" | jq -Rc '{username: "alice", password: ., role: "member"}' |
  crab_api admin --data @- "$API/users" | jq -r .id)
unset PW
crab_api admin -X PUT --data '{"role": "maintainer"}' "$API/projects/demo/members/$ALICE" | jq -c .
```

```text
{"key":"demo","name":"Demo","scan_path":"/scan/demo"}
{"user_id":2,"username":"alice","role":"maintainer"}
```

In the WebUI the same steps are the create form on the Projects page, the Users page (administrators only) and the project's Settings tab for the scan path and members ([WebUI pages](../webui.md#pages)). For CI uploads, a maintainer creates a project token with the `scan:upload` scope on the Settings tab and stores it as a CI secret.

### 9. Run a scan as the maintainer

```bash
crab_login alice
JOB=$(crab_api alice --data '{"source": {"type": "path", "path": "/scan/demo"}, "options": {"sbom": true}}' \
  "$API/projects/demo/jobs" | jq -r .id)
for _ in $(seq 120); do
  STATUS=$(crab_api alice "$API/jobs/$JOB" | jq -r .status)
  [ "$STATUS" = queued ] || [ "$STATUS" = running ] || break
  sleep 5
done
crab_api alice "$API/jobs/$JOB" | jq '{status, attempts, worker, scan_id, error}'
```

```json
{
  "status": "succeeded",
  "attempts": 1,
  "worker": "21f6a3f15996",
  "scan_id": 1,
  "error": null
}
```

The loop waits at most ten minutes and also ends on `failed` or `cancelled`, with the reason in `error`. The verified job took about 35 seconds. Without `options.engines`, the worker runs every installed engine that applies (`auto`). A path outside the project's scan path is refused before any job exists:

```bash
crab_api alice --data '{"source": {"type": "path", "path": "/scan"}}' "$API/projects/demo/jobs"
```

```text
{"detail":"source.path is outside the project's scan_path"}
```

curl also reports the HTTP status 422 and exits with status 22.

### 10. Verify worker health

```bash
crab_api admin "$API/workers" | jq '.items[] | {name, active, last_seen_at, current_job, capabilities}'
docker compose ps --format 'table {{.Service}}\t{{.Status}}'
docker compose logs --no-log-prefix worker
```

```text
{
  "name": "21f6a3f15996",
  "active": true,
  "last_seen_at": "2026-12-09T15:48:18Z",
  "current_job": null,
  "capabilities": {
    "git": false
  }
}
SERVICE   STATUS
api       Up About a minute (healthy)
worker    Up 38 seconds
worker: warning: --allow-insecure-server is set; the worker token travels unencrypted over plain http
worker 21f6a3f15996: polling http://api:8080 (git disabled)
worker 21f6a3f15996: claimed job 1 for project demo
worker 21f6a3f15996: job 1 completed as scan 1
```

The warning is expected: the token crosses only the internal `workers` network. A worker asks for work every 10 seconds, and `active` means that it did so within the last `CRAB_LEASE_SECONDS` (300 by default, at least 60). The name is the container's host name, so a recreated worker appears under a new name, and the old one stays listed as active until that time has passed. The `api` service has a Docker health check; the worker has none, so use this list and its log. Neither shows that the engines and databases work: the scan's coverage does.

### 11. Verify scan coverage

```bash
SCAN=$(crab_api alice "$API/jobs/$JOB" | jq -r .scan_id)
crab_api alice "$API/scans/$SCAN" | jq -c '{status, coverage_complete, errors}'
crab_api alice "$API/scans/$SCAN" | jq -r '.imports[] | [.producer, .status, (.reason // "")] | @tsv'
crab_api alice "$API/scans/$SCAN" | jq -c '.imports[] | select(.frameworks) | .frameworks'
crab_api alice "$API/scans/$SCAN/findings" | jq -r '.items[] | [.producer, .rule, .severity, .path, .line] | @tsv'
```

```text
{"status":"failed","coverage_complete":false,"errors":[]}
opengrep	complete
bandit	complete
gitleaks	complete
checkov	complete
shellcheck	skipped	not_applicable
psscriptanalyzer	skipped	not_applicable
trivy	complete
trivy-image	skipped	not_applicable
osv	complete
[{"framework":"arm","status":"skipped","reason":"not_reported"},{"framework":"cloudformation","status":"skipped","reason":"not_reported"},{"framework":"dockerfile","findings":1,"status":"complete"}]
crab	CRAB-CTR-001	medium	Dockerfile	2
bandit	B323	medium	client.py	4
crab	CRAB-PY-001	medium	client.py	4
checkov	CKV_DOCKER_2	unknown	Dockerfile	1
```

Answer three questions separately:

| Question | Where to look | Verified scan |
|---|---|---|
| Did the job run? | The job's `status` | `succeeded`: a report was stored. It does not mean that the policy passed or that every engine ran. |
| Did the policy pass? | The scan's `status`: `passed`, `failed` or `incomplete` | `failed`: the default policy fails on any finding, and there are four |
| Was everything evaluated? | `errors`, every `imports` row and its `frameworks`, `coverage_complete` | No errors, and every engine that applies completed. `coverage_complete` is `false` because Checkov selected its ARM and CloudFormation frameworks for the JSON files and reported nothing for them (`not_reported`); an npm manifest is neither, so this gap is expected here. Investigate every `failed` or `partial` row and every skip you cannot explain ([Checkov framework coverage](../coverage.md#checkov-framework-coverage)). |

This is the same job when the vulnerability databases are missing, for example because step 6 was skipped or the cache volume was lost:

```text
{"status":"incomplete","coverage_complete":false,"errors":[{"input":7,"producer":"trivy","reason":"producer_failed"},{"input":9,"producer":"osv","reason":"producer_failed"}]}
trivy	failed	database_missing
osv	failed	database_missing
```

The job still reports `succeeded`. [Prepare the databases](#6-prepare-the-vulnerability-databases) again and repeat the scan.

### 12. Check the dashboard, download the results and sign out

```bash
crab_api alice "$API/projects/demo/dashboard" | jq -c '{latest: .latest_scan.id, posture: .posture_scan.id, posture_gap}'
crab_api alice -o "$CRAB_TMP/demo-report.html" "$API/scans/$SCAN/report?format=html"
crab_api alice "$API/scans/$SCAN/sbom" | jq -r '.components[] | select(.type == "library") | "\(.name) \(.version)"'
```

```text
{"latest":1,"posture":1,"posture_gap":null}
crab-demo-inventory 1.0.0
crab-demo-leaf 1.0.0
```

Dashboards count each project's *posture scan*, not simply its newest scan. A job scan records no branch, so it counts for the default branch, and it replaces the posture scan only if it evaluated every producer that the posture scan evaluated. When the databases were missing, the incomplete scan became `latest_scan`, while the dashboard kept the earlier complete scan and explained why: `{"reasons":["missing_producers"],"missing_producers":["osv","trivy"]}`. See [dashboards](../api.md#dashboards).

The HTML report is a standalone file; the scan page in the WebUI offers the other formats. Sign out when you are done:

```bash
crab_api alice -X POST "$API/auth/logout"
crab_api admin -X POST "$API/auth/logout"
rm -rf "$CRAB_TMP"
```

## Operate the service

### Routine checks

The API calls in this section use the helper functions and variables from [step 8](#8-provision-project-access). In a new shell, define them again, create `CRAB_TMP` and run `crab_login admin`.

```bash
curl -fsS http://127.0.0.1:8080/api/v1/health; echo
crab_api admin "$API/workers" | jq -c '.items[] | {name, active, last_seen_at}'
crab_api admin "$API/jobs?status=failed" | jq -c '.items[] | {id, project, finished_at, error}'
docker system df
```

Look for workers that stopped polling, failed jobs, scans marked "coverage incomplete" in the WebUI, and free disk space. Sessions last `CRAB_SESSION_HOURS` (12 by default); call `crab_login` again after they expire.

### Refresh the vulnerability databases

Repeat [step 6](#6-prepare-the-vulnerability-databases) as often as your policy requires: the advisory data changes daily, and scans only see what the cache holds. Keep each `cache-sha256.txt` with your evidence.

### Keep the credential key

Exceptions for credential findings (every `secrets` finding, Bandit B105, B106 and B107, and `crab/CRAB-BUILD-002`) apply only when the flagged lines were readable and the scan had a valid `CRAB_CREDENTIAL_KEY` ([credential identity](../integrations.md#credential-identity)). In the verified run, a Bandit B105 finding from a worker scan carried `"credential_identity": "hmac-sha256-v1"` and `"exception_eligible": true`. All workers of a deployment share the key from `.env` and apply it to every project they scan, so projects that need separate keys need separate deployments. CI runners that upload to the same projects need the same key, or their fingerprints differ from the workers' ([workers](../server.md#workers)). Keep a copy in your secret store. A changed or lost key changes every credential fingerprint: credential exceptions stop matching and need a new review, and earlier occurrences stay unverified when the same producer reports credentials under the new key ([#195](https://github.com/jarhu/crab-risk-scan/issues/195)).

### Put a TLS reverse proxy in front

The server speaks plain HTTP. Terminate TLS in a reverse proxy, forward to `127.0.0.1:8080`, and rate-limit sign-in requests (`POST /api/v1/auth/login`) there. Five failed sign-ins from one client address lock the account for that address for 15 minutes, and 20 from all addresses lock it for everyone: with no earlier failures, attempts from four IPv4 addresses or four IPv6 /64 networks are enough ([#111](https://github.com/jarhu/crab-risk-scan/issues/111)). These limits need the real client address: without it every client shares the proxy's address, and five failures lock an account for everyone. With the proxy on the Docker host, the API sees the proxy's connections coming from the gateway of the `crab_frontend` network, not from `127.0.0.1`:

```bash
docker network inspect crab_frontend --format '{{(index .IPAM.Config 0).Gateway}}'
```

In the verified run this printed `172.20.0.1`, and in earlier runs `172.18.0.1` and `172.19.0.1`: Docker picks a free subnet when it creates the network. Trust that address for `X-Forwarded-For`: add `FORWARDED_ALLOW_IPS=ADDRESS` to `.env`, and create `compose.override.yaml` with this service:

```yaml
services:
  api:
    environment:
      FORWARDED_ALLOW_IPS: ${FORWARDED_ALLOW_IPS:?set the proxy address in .env}
```

Then run `docker compose up -d --wait api`. In the verified run, a request with `X-Forwarded-For: 203.0.113.7` then appeared in the API's access log with that client address. Any process on the host that connects to the published port can now set the header, so keep the port bound to `127.0.0.1`. The gateway address can change when the network is recreated, for example after `docker compose down`; check it again afterwards. See the [security notes](../server.md#security-notes).

### Add workers

Set `CRAB_WORKERS` in `.env`, for example `CRAB_WORKERS=2`, and run `docker compose up -d worker`. All replicas share the worker token and the cache; each job runs in exactly one worker.

### Enable Git sources

Git sources are not part of the verified walkthrough. They need all of the following ([workers](../server.md#workers)):

- `CRAB_GIT_HOSTS` in `.env` with each allowed `host` or `host:port`; the API and the worker both read it.
- `--allow-git` added to the worker's `command` in `compose.override.yaml`.
- A network for the worker that reaches those hosts, and an egress firewall that allows nothing else: the internal `workers` network reaches only the API. The allow-list alone is not a firewall.
- Git 2.37 or newer in the scanner image, which pins each connection to the checked address. The verified image has Git 2.47.3.

### Use PostgreSQL

To use PostgreSQL, add its settings to `.env` before [step 4](#4-start-the-api-and-set-the-administrator-password), then follow steps 4 to 12 unchanged:

```bash
umask 077
PGPW=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
printf 'COMPOSE_PROFILES=postgres\nPOSTGRES_PASSWORD=%s\nCRAB_DATABASE_URL=postgresql+psycopg://crab:%s@db:5432/crab\n' "$PGPW" "$PGPW" >> .env
unset PGPW
```

`COMPOSE_PROFILES` makes every `docker compose` command include the `db` service, which the API waits for at startup. The hexadecimal password needs no escaping in the database URL.

## Back up and restore

Database backups contain password hashes, token digests, every stored report and SBOM, and the source paths and messages of every finding. Encrypt them and keep copies away from the Docker host. `.env`, `compose.override.yaml`, the credential key and the checked-out revision belong in your configuration and secret stores. The vulnerability cache needs no backup. CRAB deletes no scans, findings or job logs on its own unless you set `CRAB_RETAIN_SCANS` or `CRAB_RETAIN_JOB_DAYS` ([retention and deletion](../server.md#retention-and-deletion)), and backups keep what it deletes later; see [what stays on disk](../data-handling.md#what-stays-on-disk) for the retention decisions this leaves to you.

Both procedures write to a private directory on the host and name each backup by its time in UTC. Set the variables in every new shell before you back up; to restore an older backup, set `STAMP` to its time instead:

```bash
BACKUP_DIR=$HOME/crab-backups
umask 077; mkdir -p "$BACKUP_DIR"
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
```

### SQLite

Back up while the server runs. The command copies a consistent snapshot through SQLite's backup interface inside the `api` container and streams it to the host, so no copy stays in the data volume:

```bash
docker compose exec -T api python -c '
import shutil, sqlite3, sys, tempfile
with tempfile.NamedTemporaryFile(dir="/var/lib/crab", suffix=".backup") as copy:
    target = sqlite3.connect(copy.name)
    sqlite3.connect("/var/lib/crab/crab.db").backup(target)
    target.execute("PRAGMA journal_mode=DELETE")
    target.close()
    shutil.copyfileobj(copy, sys.stdout.buffer)
' > "$BACKUP_DIR/crab-$STAMP.db"
```

Check that the file is a readable database:

```bash
docker run --rm --network none --user "$(id -u):$(id -g)" -v "$BACKUP_DIR:/backups:ro" --entrypoint python \
  crab-risk-scan-server:local -c '
import sqlite3, sys
db = sqlite3.connect(f"file:/backups/{sys.argv[1]}?mode=ro", uri=True)
print(db.execute("PRAGMA integrity_check").fetchone()[0])
for table in ("users", "projects", "scans"):
    print(table, db.execute(f"SELECT count(*) FROM {table}").fetchone()[0])
' "crab-$STAMP.db"
```

```text
ok
users 2
projects 1
scans 1
```

Prove that a backup restores by loading it into a separate Compose project on another port, signing in and reading a scan, then removing that project and its volume:

```bash
docker compose -p crab-restore-check run --rm --no-deps -T --entrypoint python api -c '
import shutil, sqlite3, sys, tempfile
with tempfile.NamedTemporaryFile(dir="/var/lib/crab", suffix=".restore") as copy:
    shutil.copyfileobj(sys.stdin.buffer, copy)
    copy.flush()
    target = sqlite3.connect("/var/lib/crab/crab.db")
    sqlite3.connect(f"file:{copy.name}?mode=ro", uri=True).backup(target)
    target.close()
' < "$BACKUP_DIR/crab-$STAMP.db"
CRAB_PORT=18080 docker compose -p crab-restore-check up -d --wait --no-build api
(
  API=http://127.0.0.1:18080/api/v1 CRAB_TMP=$(mktemp -d)
  crab_login alice
  crab_api alice "$API/projects/demo/scans" | jq -c '[.items[] | {id, status}]'
  rm -rf "$CRAB_TMP"
)
docker compose -p crab-restore-check down --volumes
```

```text
[{"id":1,"status":"failed"}]
```

To restore the live deployment, stop the worker and the API, load the backup with the same one-off command without `-p crab-restore-check`, and start the services again:

```bash
docker compose stop worker api
docker compose run --rm --no-deps -T --entrypoint python api -c '
import shutil, sqlite3, sys, tempfile
with tempfile.NamedTemporaryFile(dir="/var/lib/crab", suffix=".restore") as copy:
    shutil.copyfileobj(sys.stdin.buffer, copy)
    copy.flush()
    target = sqlite3.connect("/var/lib/crab/crab.db")
    sqlite3.connect(f"file:{copy.name}?mode=ro", uri=True).backup(target)
    target.close()
' < "$BACKUP_DIR/crab-$STAMP.db"
docker compose up -d --wait api
docker compose up -d worker
```

The one-off container runs as the `crab` user, so the database keeps its owner. In the verified run, a project created after the backup was gone after the restore, and the worker resumed polling.

### PostgreSQL

With the PostgreSQL profile, `pg_dump` writes a compressed archive of the whole database to `BACKUP_DIR` while the server runs:

```bash
docker compose exec -T db pg_dump -U crab -d crab -Fc < /dev/null > "$BACKUP_DIR/crab-$STAMP.dump"
```

To restore, stop the worker and the API, replace the database with a new, empty one and load the archive into it:

```bash
docker compose stop worker api
docker compose exec -T db dropdb -U crab crab < /dev/null
docker compose exec -T db createdb -U crab crab < /dev/null
docker compose exec -T db pg_restore -U crab -d crab < "$BACKUP_DIR/crab-$STAMP.dump"
docker compose up -d --wait api
docker compose up -d worker
```

The new database holds only what the archive holds, so no table of a later release remains. In the verified run, a project created after the backup was gone after the restore.

### After a restore

Everything recorded after the backup is gone: scans, exceptions, users, password changes and tokens. Tokens revoked after the backup are valid again, so revoke them again. If the worker token in `.env` was created after the backup, the worker's claims fail with HTTP 401: [replace the token](#recover). Users who changed their password after the backup sign in with the previous one again; ask them to change it.

## Upgrade

Upgrade the server before the scanners that send it reports. A newer scanner can add report fields that an older server rejects with HTTP 422, while the server needs workers of its own release. Read the [migration notes](../roadmap.md) and the release notes of every version between the two revisions first, and compare the deployment files:

```bash
git fetch --tags origin
git diff --stat "$(git rev-parse HEAD)" NEW_REVISION -- compose.yaml deployments crab_risk_scan/engines.lock.json
```

Replace `NEW_REVISION` with the tag or commit you reviewed. The next commands need `BACKUP_DIR` from [back up and restore](#back-up-and-restore), and the helper functions from [step 8](#8-provision-project-access) with an administrator session:

```bash
git rev-parse HEAD > "$BACKUP_DIR/previous-revision"
docker image tag crab-risk-scan-server:local crab-risk-scan-server:rollback
docker image tag crab-risk-scan:local crab-risk-scan:rollback
crab_api admin "$API/jobs?status=running" | jq .total
docker compose stop worker
```

1. The first three commands record the running revision and keep its images for a [rollback](#roll-back-an-upgrade).
2. Wait until no job is running (`0`), or cancel the running jobs, then stop the workers.
3. [Back up the database](#back-up-and-restore) and copy `.env`.
4. Stop the API, check out the new revision and build it. The build needs network access.

   ```bash
   docker compose stop api
   git checkout --detach NEW_REVISION
   docker compose build
   ```

5. Start the API. It upgrades the database schema at startup. Check that it runs the image you just built:

   ```bash
   docker compose up -d --wait api
   docker inspect --format '{{.Image}}' "$(docker compose ps -q api)"
   docker image inspect --format '{{.Id}}' crab-risk-scan-server:local
   ```

6. If the new revision changes Trivy or OSV-Scanner in `crab_risk_scan/engines.lock.json`, [refresh the databases](#6-prepare-the-vulnerability-databases).
7. Add the settings that the new `compose.yaml` reads to `.env`. For example, an upgrade from `v0.3.2` needs `CRAB_CREDENTIAL_KEY`: generate it with the `printf 'CRAB_CREDENTIAL_KEY=…'` line of [step 5](#5-create-the-worker-credentials-and-start-the-worker).
8. Start the workers: `docker compose up -d worker` recreates them with the new image, the new `compose.yaml` and `.env`.
9. Run a scan as in [steps 9 to 11](#9-run-a-scan-as-the-maintainer) and compare its coverage with the last scan before the upgrade.
10. Upgrade CI runners and other report producers last.

The rehearsed upgrade from `v0.3.2` changed `compose.yaml` and the scanner image's hash-locked Python requirements, not the engines. The worker service gained `init: true`, `--allow-insecure-server` and `CRAB_CREDENTIAL_KEY`. The API moved the database from schema 2 to schema 4 and kept the existing scan. Scans stored before the upgrade form their own history stream ([finding history](../roadmap.md#upgrading-to-finding-history-and-ownership)), so the four findings of the demo appeared as eight open history entries, four in the old stream and four in the new one. The comparison between the scans before and after the upgrade showed all four as unchanged.

## Roll back an upgrade

An older server refuses a database that a newer release has upgraded. In the rehearsal the API restarted in a loop with:

```text
Server start failed: database schema 4 is newer than this CRAB release (schema 2); upgrade crab-risk-scan
```

Roll back the images, the revision and the database together. Everything stored after the upgrade is lost.

```bash
docker compose stop worker api
git checkout --detach "$(cat "$BACKUP_DIR/previous-revision")"
docker image tag crab-risk-scan-server:rollback crab-risk-scan-server:local
docker image tag crab-risk-scan:rollback crab-risk-scan:local
```

Then load the backup taken before the upgrade: the one-off `docker compose run` command for [SQLite](#sqlite), or `dropdb`, `createdb` and `pg_restore` for [PostgreSQL](#postgresql). Start the services without building:

```bash
docker compose up -d --no-build --wait api
docker compose up -d --no-build worker
```

If you upgraded CI runners or other producers, roll them back before the server.

## Recover

| Situation | Recovery |
|---|---|
| Lost administrator password | `docker compose exec api crab-risk-scan admin set-password admin` sets a new one and revokes that user's sessions |
| Sign-in refused with HTTP 429 after failed attempts | `docker compose exec api crab-risk-scan admin unlock NAME` clears the account's locks from every client address. A lock otherwise ends after 15 minutes. The limit of one client address across accounts is not cleared. |
| Worker token exposed, or worker claims fail with HTTP 401 | Find and delete the token: `crab_api admin "$API/tokens" \| jq -c '.items[] \| {id, name, prefix, last_used_at}'`, then `crab_api admin -X DELETE "$API/tokens/ID"`. Delete the old line from `.env` with `sed -i '/^CRAB_WORKER_TOKEN=/d' .env`, then run the first four commands of [step 5](#5-create-the-worker-credentials-and-start-the-worker) with a new token name. `docker compose up -d worker` recreates the worker, which polls again with the new token. |
| Scans fail Trivy or OSV-Scanner with `database_missing` | [Prepare the databases](#6-prepare-the-vulnerability-databases) again |
| Damaged or lost database | [Restore](#back-up-and-restore) the latest backup, then check the [tokens](#after-a-restore) |
| A job stays `running` after its worker died | Its lease expires after `CRAB_LEASE_SECONDS`; the job returns to the queue until it has had `CRAB_JOB_MAX_ATTEMPTS` attempts and then fails. A maintainer can cancel it with `POST /api/v1/jobs/{id}/cancel`. See [workers](../server.md#workers). |
| The dashboard shows the wrong posture scan | A maintainer chooses another with `PUT /api/v1/projects/{key}/posture` ([dashboards](../api.md#dashboards)) |
| Credential key lost or changed | Put the new key in `.env`, run `docker compose up -d worker` and give CI runners of the same projects the same key. Review the credential exceptions again and establish a new baseline; findings that turn fixed or resolved after the change are not remediation ([credential identity](../integrations.md#credential-identity)). |

[Server reference](../server.md) · [API reference](../api.md) · [WebUI](../webui.md) · [Network policy](../network.md) · [Data handling](../data-handling.md) · [Integrations](../integrations.md) · [CI runner](../ci.md) · [Roadmap and migrations](../roadmap.md)
