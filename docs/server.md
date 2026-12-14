# Self-hosted server

`crab-risk-scan serve` runs the REST API, the WebUI and the schedule loop in one process. Workers run `crab-risk-scan worker` on the scanner image and call the same CLI as local scans. The server stores reports, SBOMs, findings, exceptions, jobs and schedules in SQLite or PostgreSQL. The [API reference](api.md) lists every endpoint.

For a tested walkthrough from a fresh checkout to a verified scan, with backups, upgrades and recovery, follow the [deployment and operations guide](guides/system-owners.md). This page is the reference for the settings, roles and mechanisms it uses.

## Install and run

The server needs the `server` extra. PostgreSQL needs the `postgres` extra and DOCX downloads need the `docx` extra.

```sh
pip install 'crab-risk-scan[server,docx]'
crab-risk-scan serve --host 127.0.0.1 --port 8080
```

On the first start with an empty user table, the server creates an administrator. It uses `CRAB_ADMIN_USERNAME` (default `admin`) and `CRAB_ADMIN_PASSWORD`. If the variable is unset, the server generates an undisclosed password. Run `crab-risk-scan admin set-password admin` against the same database to choose your password. Substitute the configured username if needed. Only the scrypt hash is stored.

Release wheels and the server image contain the WebUI. A source checkout needs `npm ci && npm run build` in `web/` first. Without the assets, `/` shows a page that explains this, and the API keeps working.

## Offline deployment qualification

From a clean checkout on a Linux Docker host with Buildx, Compose v2 and Python 3.10+, run `python3 tests/deployment/smoke.py /tmp/crab-offline-evidence` with a new output directory. The build needs network access for the pinned images, engines and rolling advisory databases. The scanner runs the dependency fixture with `--network none`. The harness then exercises the shipped Compose services with fresh SQLite and PostgreSQL volumes, checks both report exports and the SBOM, and verifies a real Git checkout on a separate internal network. It removes its own containers, volumes, networks and image tags when finished.

The [Offline deployment workflow](https://github.com/jarhu/crab-risk-scan/actions/workflows/offline-deployment.yml) records the commit, CI attempt URL, build inputs, Docker versions, digests, database hashes, offline report and per-backend results. Release checks also verify installed package versions and dependency compatibility. To repeat against registry artifacts, add `--check-dependencies --scanner-image REPO@sha256:DIGEST --server-image REPO@sha256:DIGEST`. This mode pulls the native platform from each release index and never builds, retags or removes the supplied images. Only a passing run for the exact release artifacts counts; rolling advisory counts can change between builds.

The [Git fixture](../tests/deployment/git_fixture.py) checks a real checkout and the validated address in the Git/curl trace. The [PostgreSQL check](../tests/deployment/compose_checks.py) verifies the per-client login budget under concurrent requests and a single scan after concurrent worker completions. These extend the original mock/SQLite tests, not to arbitrary Git versions, production concurrency or external infrastructure.

## Docker Compose

`compose.yaml` at the repository root defines the deployment.

| Service | Image | Networks | Purpose |
|---|---|---|---|
| api | `deployments/docker/server.Dockerfile` | frontend, workers, database | API, WebUI and scheduler. Publishes port 8080 on `127.0.0.1` by default. |
| worker | `deployments/docker/scanner.Dockerfile` | workers (internal) | Claims jobs and runs scans. Reaches only the API. |
| db | `postgres:17-alpine`, profile `postgres` | database (internal) | Optional PostgreSQL. |

| Volume or mount | Mounted at | Contents |
|---|---|---|
| crab-data | `/var/lib/crab` in api | SQLite database |
| `${CRAB_SCAN_DIR:-./scan}` | `/scan` in api and worker, read-only | Repositories that path jobs may scan |
| crab-cache | `/opt/crab/cache` in worker | Trivy and OSV vulnerability databases |
| crab-postgres | PostgreSQL data directory | PostgreSQL database |

```sh
mkdir -p scan
docker compose up -d --build api
docker compose exec api crab-risk-scan admin set-password admin  # if CRAB_ADMIN_PASSWORD was unset
docker compose exec api crab-risk-scan admin create-token compose-workers --scope worker --output-file /var/lib/crab/worker.token
export CRAB_WORKER_TOKEN="$(docker compose exec -T api cat /var/lib/crab/worker.token)"
docker compose up -d --build worker
```

The worker network is internal. For the default Compose project `crab`, build the worker and seed its cache from a connected host: `docker compose build worker`, then `docker run --rm --network bridge -v crab_crab-cache:/opt/crab/cache crab-risk-scan:local db update`. If you override the Compose project name, substitute its cache volume. Alternatively use `docker compose build --build-arg PREFETCH_DB=true worker` before creating a fresh cache volume; an existing volume masks the image's cache. Git jobs need a network that reaches the allow-listed Git host, `--allow-git` on the worker command and the host in `CRAB_GIT_HOSTS`. `CRAB_WORKERS` sets the number of worker replicas. The worker service sets `init: true` so that processes orphaned by a killed scan are reaped; give workers started another way an init too (`docker run --init`).

For PostgreSQL, set `POSTGRES_PASSWORD` and `CRAB_DATABASE_URL=postgresql+psycopg://crab:<password>@db:5432/crab` in `.env`, then run `docker compose --profile postgres up -d --build`.

## Configuration

| Setting | Flag | Environment | Default |
|---|---|---|---|
| Listen address | `--host`, `--port` | | `127.0.0.1`, `8080` |
| Database URL | `--database` | `CRAB_DATABASE_URL` | `sqlite:///<data dir>/crab.db` |
| Data directory | `--data-dir` | `CRAB_DATA_DIR` | Platform user data directory, `crab-risk-scan` |
| Allowed scan roots for path jobs | | `CRAB_SCAN_ROOTS` (`os.pathsep`-separated absolute paths) | none: path jobs are rejected |
| Allowed git hosts | | `CRAB_GIT_HOSTS` (comma-separated `host` or `host:port`) | none: git sources are rejected |
| Worker vulnerability database cache | | `CRAB_CACHE_DIR` | Scanner’s user cache, `/opt/crab/cache` in the image |
| First administrator | | `CRAB_ADMIN_USERNAME`, `CRAB_ADMIN_PASSWORD` | `admin`, generated password |
| Session lifetime in hours | | `CRAB_SESSION_HOURS` | 12 |
| Job lease in seconds | | `CRAB_LEASE_SECONDS` | 300 |
| Attempts per job before it fails | | `CRAB_JOB_MAX_ATTEMPTS` | 3 |
| Schedule loop | `--no-scheduler` | `CRAB_SCHEDULER=0` | enabled |
| Schedule loop interval in seconds | | `CRAB_SCHEDULER_INTERVAL` | 30 |
| Scans kept per project branch | | `CRAB_RETAIN_SCANS` (1 or more) | unset: every scan is kept |
| Days a finished job is kept | | `CRAB_RETAIN_JOB_DAYS` (1 to 36500) | unset: every job is kept |
| Trusted reverse proxies | `--forwarded-allow-ips` | `FORWARDED_ALLOW_IPS` (read by uvicorn) | `127.0.0.1` |
| Failed sign-ins per account from all client addresses per lockout window | | `CRAB_LOGIN_MAX_FAILURES_PER_ACCOUNT` | 20 |
| Failed sign-ins per client address per lockout window | | `CRAB_LOGIN_MAX_FAILURES_PER_CLIENT` (0 disables) | 100 |
| Concurrent password hash computations | | `CRAB_PASSWORD_HASH_CONCURRENCY` | 4 |
| OpenAPI document and Swagger UI | | `CRAB_API_DOCS=1` | disabled |
| Credential identity key | | `CRAB_CREDENTIAL_KEY` (64 hex characters), in the worker and scan environment only. The API server never reads it. See [Workers](#workers). | unset: credential findings cannot be excepted or matched across scans |

Uploads accept up to 32 MiB per report and per SBOM. Larger documents receive 413. Uploaded documents and most other JSON request bodies containing a lone surrogate escape receive 422. A job completion is the exception: it stores lone surrogates in `log` as `?`, and a `worker` name containing one matches no lease and receives 409.

`CRAB_GIT_HOSTS` entries match the URL host exactly and case-insensitively. An entry without a port matches only the scheme's default port (443 or 80). Literal loopback, link-local, unspecified, multicast and reserved addresses are rejected even when listed. Existing schedules are checked again at every run.

| Per-project limit | Value | Beyond the limit |
|---|---|---|
| Schedules | 50 | 422 |
| Queued jobs | 100 | 422; a due schedule run is skipped and counted on the schedule |

The server creates missing tables at startup and records the schema version in `crab_schema`. It refuses to start on a database written by a newer release. The upgrade to schema 3 adds columns and the finding history tables without reading stored reports. Existing scans then wait for history processing. The schedule loop processes them in bounded batches, and history requests process a batch for their project. The upgrade to schema 4 adds the `scans.posture` column and its index without reading stored reports. Existing scans are then decided from their stored coverage, oldest first, by the next upload of their project and by the schedule loop; dashboards show the newest scan of a project until its scans are decided. Coverage stored by a schema-3 release has no file count, so a producer such a scan skipped as `not_applicable` or `no_packages` counts as missing; see [Upgrading to posture scans](roadmap.md#upgrading-to-posture-scans). The upgrade to schema 5 adds the skipped runs of schedules, the retention state of history streams, the owners of each finding history row, copied from the findings of its last-seen scan, and an index of scans by branch; see [Upgrading to retention and scan deletion](roadmap.md#upgrading-to-retention-and-scan-deletion). The upgrade can run again after an interruption.

## Users and roles

| Role | Scope | Can |
|---|---|---|
| admin | global | Everything, including users, projects, service tokens, the job queue and workers |
| member | global | Sign in and see projects where they hold a membership |
| maintainer | project | Upload scans, triage exceptions, run jobs inside the project's scan path, manage schedules, project settings except the scan path, members and project tokens |
| viewer | project | Read scans, findings, reports, exceptions, jobs and dashboards |

Projects that a principal cannot see answer 404. Visible projects with an insufficient role answer 403.

`crab-risk-scan admin` manages users and tokens directly in the database. It accepts `--database` and `--data-dir` like `serve`.

| Command | Effect |
|---|---|
| `admin create-user NAME [--role admin\|member] [--password-stdin]` | Create a user. Prompts twice on a terminal. |
| `admin set-password NAME [--password-stdin]` | Replace the password, revoke sessions and clear the account's sign-in lockouts |
| `admin unlock NAME` | Clear the account's failed sign-in counters and lockouts, from every client address. The limit of a client address across accounts stays. |
| `admin create-token NAME --scope SCOPE [--scope ...] [--project KEY] --output-file FILE` | Write the token to a new file in a private directory. Existing files and a directory reached through a link inside the working directory are refused. If the token cannot be written or saved, the file is removed. On POSIX the file has mode 0600. On Windows it inherits the directory's ACL, so it is only as private as that directory: use a directory whose ACL admits only the operator. |
| `admin list-tokens [--project KEY]` | List tokens with their 12-character prefix, never the secret |

## API tokens

| Scope | Grants | Who creates it |
|---|---|---|
| `scan:upload` | `POST /projects/{key}/scans`. CI runners use it. | Admins; maintainers for their project |
| `read` | Read endpoints of the bound project, or of all projects for unbound tokens | Admins; maintainers for their project |
| `worker` | Claim, heartbeat, complete and fail jobs of every project | Admins only, never bound to a project |

Tokens start with `crab_`. The server stores only their SHA-256 digest.

Any `worker` token can claim any project's job and receives its source. Treat worker tokens as instance-wide credentials.

A token created through the API stays valid only while its creator is active and could still create it: a project-bound token created by a non-admin needs the creator to remain a maintainer of that project, and a global token needs the creator to remain an admin. Deleting the creator deletes the token. Tokens created with `admin create-token` have no creator and are unaffected.

## Workers

Path jobs accept optional caller-supplied labels in `options`, for example `{"revision":"abc123","branch":"feature/demo"}`. Use them for a known checkout snapshot. The worker does not verify these labels against the filesystem. Git jobs use the checked-out revision and requested ref instead.

```sh
crab-risk-scan worker --server https://crab.example.com \
    --scan-root /srv/repos [--allow-git] [--git-host HOST[:PORT] ...] [--name NAME] [--poll-interval 10] \
    [--timeout 3600] [--once] [--engine-manifest FILE] [--network-policy FILE ...] [--allow-insecure-server]
```

The worker reads its token from the `CRAB_WORKER_TOKEN` environment variable, which keeps it out of process listings; `--token` exists but exposes the token on the command line. The startup line names only the server's scheme, host and port, never the path or query of `--server`.

A successful job means the report was delivered. Check the last line of the job log for scan completeness, finding and error counts, and the scanner exit status.

Set `CRAB_CACHE_DIR` in the worker process to the trusted, prepared Trivy and OSV database cache outside all checkouts. There is no `worker --cache-dir` flag. For credential triage, the worker also needs `CRAB_CREDENTIAL_KEY`, described below. Neither setting on the API process changes a separate worker container’s environment.

`--server` must use https unless it is a loopback address (`localhost`, `127.0.0.1` or `::1`) and must not contain credentials; otherwise the worker exits 2 at startup without contacting the server. Other `*.localhost` names count as remote because the system resolver may send them to DNS, while bare `localhost` normally resolves from the hosts file. `ci --server` applies the same loopback rule. `--allow-insecure-server` lifts the https rule for a trusted private network and prints a warning, but it does not bypass a network policy. Workers and CI uploads connect directly over plain HTTP to loopback addresses, even when `HTTP_PROXY` is set. Other connections continue to use system proxy settings unless a network policy disables proxies.

Under a [network policy](network.md), the server origin needs the `server` purpose and git sources need `git`. A refused server stops the worker at startup with exit 2, and a refused git source fails the job before name resolution. The worker passes its `--network-policy` files to each scan. The Compose worker reaches the API at `http://api:8080` on the internal `workers` network and passes `--allow-insecure-server` for it. A policy still refuses that URL: plain http is allowed only for numeric loopback addresses. Under a policy, give the worker an HTTPS endpoint.

The worker uses only the standard library. Each job runs this command in a private temporary directory, so the target never lands on the Python import path:

```text
python -m crab_risk_scan scan <dir> --output <tmp>/report.json [--sbom --output <tmp>/sbom.cdx.json]
       [--engines E] [--fail-on L] [--revision SHA] [--branch REF] [--repository URL] [--engine-manifest FILE]
       [--network-policy FILE ...] [--engine-policy FILE ...]
```

The worker checks `--engines` names against the engine registry before running the scan, and passes the normalized list (`osv` becomes `osv-scanner`). A job with an unknown name or with `trivy-image` fails with `invalid engines option: ...` and runs no scan.

With `--engine-policy FILE` (repeatable), the worker resolves each [engine discovery policy](integrations.md#engine-discovery-policy) to an absolute path at startup, loads it with the system policy and `CRAB_ENGINE_POLICY`, refuses to start (exit 2) when a policy is invalid or contradicts the engine manifest, and passes the files to every scan. Each scan also loads the system policy and the inherited `CRAB_ENGINE_POLICY` (which must be absolute) and checks every policy file again against the job's source. An engine the policy blocks fails its import, so the stored scan is incomplete (exit 2). The scan inherits the worker's environment, which is part of the operator's trusted base.

With `--engine-manifest` (default `CRAB_ENGINE_MANIFEST`), the worker refuses to start when the [engine manifest](integrations.md#engine-integrity-manifest) cannot be used and passes its absolute path to every scan. Each scan checks the manifest again against the job's source. A refused engine fails its import, so the stored scan is incomplete (exit 2).

The worker never passes `--keep-raw`. Exit 0, 1 or 2 with a report completes the job and stores a scan. A `succeeded` job means a report was stored, not that the gate passed or all engines ran. Open the linked scan and inspect its errors and imports. Other outcomes fail the job with a log tail of at most 64 KiB.

Set `CRAB_CREDENTIAL_KEY` on every worker. Credential findings (all `secrets` findings, Bandit B105, B106 and B107, and `crab/CRAB-BUILD-002`) can be excepted and matched across scans only when the scan that produced them had a valid key; see [Triage and reports](#triage-and-reports). The scan subprocess inherits the worker's environment and computes the credential identity itself. External engines run with an isolated environment that does not include the key. Any worker can claim any project's job, so all workers of a deployment must share one key, and they apply it to every project they serve. CI runners that upload to the same project need the same key, or their fingerprints differ from the workers'. The earlier credential stays unverified when the same producer still reports credentials and key continuity is uncertain. Separate keys per project need separate deployments. Rotating the key changes every credential fingerprint, so existing credential exceptions stop matching and need a new review. Generate a key with `python -c "import secrets; print(secrets.token_hex(32))"` and store it like the worker token. The Compose worker reads `CRAB_CREDENTIAL_KEY` from `.env`.

| Mechanism | Behaviour |
|---|---|
| Claim | A conditional update on the job status hands each queued job to exactly one worker |
| Lease | `CRAB_LEASE_SECONDS`. The worker sends heartbeats every third of the lease, and at least every 10 seconds. Each heartbeat also checks for cancellation. |
| Lost worker | Expired leases return the job to the queue until `CRAB_JOB_MAX_ATTEMPTS`, then the job fails |
| Cancellation and timeout | The worker notices a cancelled job at its next heartbeat, normally within about 11 seconds, and then stops the scan subprocess. It notices later when heartbeats fail or the server answers slowly, because a heartbeat request can wait up to the 120-second client timeout. The worker sends SIGTERM, so the scan stops its engine and removes its workspaces, and kills the scan after 15 seconds or when the wait is interrupted. On Windows it kills the scan's process tree, engines included, at once. The scan's `TMPDIR`, `TMP` and `TEMP` point inside the job's temporary directory, so the worker removes what a killed scan left behind. When the scan is killed after the grace period or dies, its engine guard kills the engine within milliseconds; the worker logs a job directory it could not remove. On Windows a scan that dies on its own still leaves its engine running. A cancel during a git checkout takes effect after the current git step. When the scan finishes before the worker sees the cancel, the server refuses the result with 409, and the worker logs that the job was cancelled and discards the result. |
| Path sources | Must stay inside `CRAB_SCAN_ROOTS` on the server and inside `--scan-root` (or `CRAB_SCAN_ROOTS`) on the worker. Jobs created by non-admins, and schedule sources last set by a non-admin, must also stay inside the project's `scan_path`, which only admins set; without one they are rejected. A schedule edit that re-sends the stored source keeps its owner ([schedules API](api.md#schedules)). UNC and device paths are rejected. A path must first lie lexically inside a root, as configured or as resolved (temporary folders are reached through aliases such as macOS `/var` and Windows 8.3 short names); only then is it resolved, and the result must stay inside the resolved root, which catches symlink escapes. |
| Git sources | http or https URLs without credentials whose host is listed in `CRAB_GIT_HOSTS`. Only workers started with `--allow-git` receive them. `--git-host` (default `CRAB_GIT_HOSTS`) restricts hosts on the worker when set. The worker resolves the host, refuses loopback, link-local, unspecified, multicast and reserved addresses, and pins git to the checked address with `http.curloptResolve` (Git 2.37 or newer). Restrict worker egress as well as `CRAB_GIT_HOSTS`. Git runs with a minimal environment, no credential helpers, redirects, LFS filters, submodules, hooks or symlinks, and only the http and https protocols. Job logs contain a failure category, never git's output. |
| Server responses | A response that is not a JSON object (a proxy error page, a captive portal, an empty, oversized or malformed response) counts as a server error, and so does a completion answer without a scan ID or a heartbeat answer without a lease or cancellation flag. The worker logs a fixed message without the response body and retries: claims with the poll backoff, results in up to three attempts. The heartbeat keeps retrying too. The lease counts as lost when the server answers 401, 403, 404 or 409, or when no heartbeat has succeeded for a whole lease, because the server then refuses the lease (it requeues the job, or fails it on the final attempt). The worker treats a lease longer than seven days as seven days. |
| Worker errors | An unexpected error of the worker itself while it prepares or runs a job, such as a full disk or an unwritable temporary directory, fails the job with `worker error: <type>` and never the error message, which can contain paths. The worker then waits the poll interval, doubling after each further worker error up to 300 seconds, and exits 1 after three consecutive worker errors so that a supervisor can restart or replace it. With `--once` it exits 1. A source path the worker cannot access, or a report it cannot send, fails only that job and does not count as a worker error. |
| Stop | SIGTERM finishes the current job, then exits |

## Schedules

Schedules use five-field cron expressions in UTC: minute, hour, day of month, month and day of week. Fields accept lists, ranges, steps and three-letter names. When both day fields are restricted, either one matches. Each API instance runs the schedule loop. A compare-and-set on `next_run_at` lets exactly one instance enqueue each due run, so several instances never double-enqueue. Runs missed while every instance was down are not backfilled: the next run is computed from the current time. A due run that finds the project's queue full creates no job: the schedule counts it in `skipped_runs` and `last_skipped_at`, and its next run follows the cron expression as usual.

Each run checks the stored source and options again. Job and schedule options accept only engine names from the registry (`osv` for `osv-scanner`) and answer 422 otherwise. A schedule saved by an earlier release with an unknown engine, or with `trivy-image`, records a failed job with `schedule options rejected: ...` at every run until its engines are fixed. Saving its options returns 422 until the engines field is corrected; enabling or disabling it alone still works. A stored `osv` keeps showing as `osv` until the schedule's options are saved again, while the jobs it creates use `osv-scanner`.

## Triage and reports

Credential exceptions apply only to findings with [keyed source evidence](integrations.md#credential-identity). Saving an exception answers 422 when stored findings of the project carry its fingerprint and all of them are tracking-only credentials ([exceptions](api.md#exceptions)). If a project key is lost or rotated, review both occurrences: comparison and history can mislabel a still-present credential as fixed/resolved ([#195](https://github.com/jarhu/crab-risk-scan/issues/195)).

Exceptions are stored per project and per fingerprint. A project exception overrides the exception embedded in an uploaded report for the same fingerprint. Embedded exceptions without a project counterpart still apply. Expired exceptions (on or after `expires`) never suppress. Summary counts, findings, dashboards and report downloads use the current exceptions. The stored `policy` section and scan status record the gate result at scan time. Re-gate in CI with the exported exceptions file:

```sh
curl -H "Authorization: Bearer $CRAB_TOKEN" -o crab-exceptions.json \
    https://crab.example.com/api/v1/projects/demo/exceptions/export
crab-risk-scan gate report.json --exceptions crab-exceptions.json
```

A credential finding without a credential identity (`credential_identity` is absent from the report finding) stays open: no project or embedded exception suppresses it, scan comparisons list it as new, and finding history never marks it resolved. This happens when the scan had no valid `CRAB_CREDENTIAL_KEY`, when the finding has no line range (for example a Checkov file-level secret) or when its source lines could not be read. A rescan with the key helps only in the first case. The finding's earlier occurrence is listed as unverified if that scan also lacked an identity. The earlier credential stays unverified when the same producer still reports credentials and key continuity is uncertain. See [coverage](coverage.md) and [upgrading stored scans and exceptions](roadmap.md#upgrading-stored-scans-and-exceptions).

## Finding history and ownership

The server tracks each finding's state across the scans of a stream: one project, target, repository, branch and scan root. A finding is `open` while present, `unverified` when it disappears from a scan that cannot verify the fix, and `resolved` when a scan without errors and with comparable coverage no longer reports it. A scan with any error verifies no absence. A later detection reopens a resolved finding. History follows the time each scan ran, so late uploads and retried jobs replay in order, and re-runs of an old commit do not change the current state. The WebUI shows this history on the finding page. The [API reference](api.md#finding-history) describes the endpoints.

Reports produced with `--service-map` or `--codeowners` carry per-finding ownership. The server stores it with each finding for the `service`, `owner` and `ownership` filters. Report downloads recount the ownership summary under the current exceptions. Ownership never grants access: a user named in CODEOWNERS still needs a project role.

## Retention and deletion

The server keeps every scan and job until its project is deleted, unless retention is configured. The schedule loop applies retention after history and posture processing, so an instance started with `--no-scheduler` never deletes anything on its own.

| Setting | Deletes | Keeps |
|---|---|---|
| `CRAB_RETAIN_SCANS=N` | Scans beyond the newest N of each project branch, in scan-list order (newest upload first; scans without a branch form one group), with their findings, report and SBOM. At most 100 scans per loop run. | Each project's newest scan, its posture scan and scans whose posture is not decided yet. A project whose finding history still waits for processing is pruned later. |
| `CRAB_RETAIN_JOB_DAYS=D` | Succeeded, failed and cancelled jobs, with their logs, that finished more than D days ago. At most 5,000 jobs per loop run. | Queued and running jobs, jobs without a finish time and each schedule's last job |

Retention never rewrites finding history: first and last sightings, status, events, remediation deadlines and owners stay. History points and events that refer to a deleted scan carry `available: false`, and the WebUI shows them without a link. A stream that lost scans to retention is truncated: from then on, a scan that ran before the newest scan the stream applied, or that sorts before its current state, such as a late upload or a re-run of an older revision, is stored and listed but changes no history. Newer scans apply as before. The server keeps the stored coverage of deleted scans that history rows still verify absences against. Dashboards, trends, scan lists and comparisons cover the remaining scans. A scan whose job was deleted keeps no job link.

An administrator deletes a single scan, for example one whose report holds data that should not have been stored, with `DELETE /api/v1/scans/{id}` or Delete scan on the scan page. The scan, its findings, report and SBOM are removed, and the finding history of its stream is recalculated from the stream's remaining scans, as if the scan had never been uploaded. In a truncated stream this also forgets what history learned only from scans that retention deleted, and the stream is no longer truncated. Deleting the project's posture scan decides the later scans again against the posture scan before it. The scan's job keeps no link to it, a duplicate completion of that job answers 409, and the scan's upload ID can be used again.

New scans and jobs never take the id of a deleted one. On SQLite, which would otherwise reuse the largest id, they take ids above the highest ever given, recorded in `crab_sequences`. SQLite reuses the space of deleted rows but does not shrink `crab.db`: stop the server and run `sqlite3 crab.db "VACUUM"` to return it to the file system. PostgreSQL's autovacuum reuses the space; `VACUUM FULL` returns it. Backups keep deleted data until the backups themselves are deleted.

## SQLite data directory

The SQLite database holds users, password hashes, session and API token digests, stored reports, SBOMs, findings and job log tails. `serve` and `admin` prepare its location before they open it, whether it comes from `--data-dir`, `CRAB_DATA_DIR`, the platform default or a `sqlite:///` URL in `--database` or `CRAB_DATABASE_URL`.

| | POSIX | Windows |
|---|---|---|
| Missing directories | Created with mode 0700, whatever the umask | Created with mode 0700: Python 3.13 (also 3.12.4 and 3.11.10) restricts access to the owner; older versions inherit the parent's ACL |
| Existing directories | Unchanged | Unchanged, inherited ACL |
| Missing `crab.db` | Created empty with mode 0600 (`O_CREAT \| O_EXCL \| O_NOFOLLOW`) before SQLite opens it | Created by SQLite; inherits the directory's ACL |
| `crab.db-wal`, `crab.db-shm`, `crab.db-journal` | SQLite gives them the database file's permissions, so 0600 for a database CRAB created | Inherited ACL |
| Existing `crab.db` and companions | Unchanged; each must be a regular file, not a link. A startup warning names those that group or other accounts can access. | Unchanged; each must not be a link, junction or other reparse point |

Directory links follow the [output file rules](reporting.md#output-files-and-directories): the working directory is untrusted unless it is the filesystem root or your home directory, so a relative data directory such as `--data-dir .crab-dev` must not pass through a symbolic link, junction or reparse point inside it. Other links are followed, except a POSIX symbolic link owned by another user than root or you. On Linux the parents of the data directory need only search permission (mode 0711 is enough); on other POSIX systems each parent must also be readable by the account that runs CRAB.

A companion file without `crab.db` is refused, because SQLite would replay a stale journal into the new database: remove `crab.db-wal`, `crab.db-shm` and `crab.db-journal` together with `crab.db`. A refused location stops the server with `Server start failed: cannot prepare the SQLite database: ...` and an `admin` command with `admin: cannot prepare the SQLite database: ...`, both with exit status 2. SQLite opens the database by name after this check, so keep the data directory's parents writable only by the account that runs CRAB.

| Path form | Handling |
|---|---|
| POSIX `//dir/crab.db` | Checked as `/dir/crab.db` |
| Windows `\\?\C:\dir\crab.db` | Checked as `C:\dir\crab.db` |
| Windows UNC `\\server\share\dir\crab.db`, `\\?\UNC\server\share\...` | Missing directories created as above and the files checked, but links in the path are followed: the share is your own choice, and a checkout cannot name one. SQLite's locking is unreliable on many network file systems, so prefer a local disk or PostgreSQL. |
| Windows device paths `\\.\...` and other `\\?\...` forms | Refused |
| URLs whose `uri` query flag is true (`uri=true`, `1`, `yes`, `on`, `t` or `y`) and `:memory:` | Passed to SQLite unchanged |

On Windows the database is only as private as the data directory's ACL. The default, `%LOCALAPPDATA%\crab-risk-scan`, lies in the user profile. For an existing directory or another location, choose one whose ACL admits only the account that runs CRAB. PostgreSQL storage is outside these rules.

## Backup and restore

| Database | Backup | Restore |
|---|---|---|
| SQLite | `sqlite3 crab.db ".backup crab-backup.db"` while the server runs, or copy `crab.db` after stopping it | Stop the server and replace `crab.db` |
| PostgreSQL | `pg_dump -Fc crab > crab.dump` | `pg_restore -d crab --clean crab.dump` |

In Compose, the SQLite file is `/var/lib/crab/crab.db` in the `crab-data` volume. The vulnerability cache can be rebuilt with `db update` and needs no backup.

## Security notes

| Topic | Behaviour |
|---|---|
| Passwords | scrypt (N=2^15, r=8, p=1) with a random salt, compared in constant time; 10 to 1024 characters |
| Sessions | Random bearer tokens, stored as SHA-256 digests, expiring after `CRAB_SESSION_HOURS`. Password changes and deactivation revoke them. |
| Sign-in throttling | Each attempt is counted in each of its limits before the password check, atomically, so no limit admits more checks in one window than it allows. A window lasts 15 minutes from its first attempt. Five failures for an account from one client address lock the account for that address only; other addresses can still sign in. `CRAB_LOGIN_MAX_FAILURES_PER_ACCOUNT` failures from all addresses lock the account for every address, and `CRAB_LOGIN_MAX_FAILURES_PER_CLIENT` failures lock the address for every account. A lock lasts 15 minutes from the failure that set it. Locked attempts receive 429 with Retry-After and are not counted. IPv6 addresses count per /64 network. A successful sign-in starts a new window for its account and address, which also drops the attempts from that address still being checked. The account-wide count and the count of the address across accounts stay: with the default of 20, the account limit admits at most 100 failed attempts per hour against one account, unless an administrator clears its failures. Existing sessions keep working. Behind a reverse proxy, trust the proxy's `X-Forwarded-For` by passing its address with `--forwarded-allow-ips` (uvicorn trusts only 127.0.0.1 by default), and keep clients from reaching the server directly. Do not pass `*`: uvicorn then takes the first address in the header, which a client can set unless the proxy replaces the header. Without a trusted proxy address, every client shares the proxy's address, and five failures lock an account for everyone. These limits make a deliberate lockout harder but do not prevent it ([#111](https://github.com/jarhu/crab-risk-scan/issues/111)). With the defaults and no earlier failures, failures from four IPv4 addresses or four IPv6 /64 networks are enough to lock an account for everyone, and an account limit of five or less lets one address do it, as before. Rate-limit sign-in at the reverse proxy and use `crab-risk-scan admin unlock NAME` to recover. An administrator name other than `admin` (`CRAB_ADMIN_USERNAME` at the first start, or a rename later) keeps untargeted attempts away, but user names are not secret. The schedule loop prunes expired records. |
| Password hashing | At most `CRAB_PASSWORD_HASH_CONCURRENCY` scrypt computations run at once. A request that waits more than 5 seconds receives 503 with Retry-After. |
| Request bodies | Authorization happens before an upload body is read. At most two large bodies are buffered and parsed at once, off the event loop. `NaN` and `Infinity` are rejected. |
| Uploads | Schema-3 validation with jsonschema. Errors name the JSON path and failing keyword, never the value. |
| Response headers | `nosniff`, `X-Frame-Options: DENY`, `no-referrer`, a same-origin Content Security Policy, and `no-store` on API responses |
| HTML reports | Downloaded with a sandbox Content Security Policy |
| Transport | The server speaks plain HTTP. Terminate TLS at a reverse proxy and set `FORWARDED_ALLOW_IPS` to its address. |
| SQLite | Write transactions serialize. Use PostgreSQL for many concurrent users or several API instances. |
| SQLite files | See [SQLite data directory](#sqlite-data-directory). |

[API reference](api.md) · [WebUI](webui.md) · [CI runner](ci.md) · [Reporting](reporting.md) · [Architecture](architecture.md)
